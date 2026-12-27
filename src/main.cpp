// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Zon0607

/*
 * SKey Pro v2.0.6-Secure
 * -------------------------------------------------------------------
 * [v2.0.6-Secure 安全強化與穩定性修復]
 * S1.  PIN 與 Recovery Code 改採加鹽 PBKDF2-HMAC-SHA256 (10,000 次)
 * S2.  PIN / Recovery 失敗計數每次立即持久化至 NVS；Web /auth 與
 *      /verifyoldpin 共用同一套持久化鎖定與永久鎖定機制
 * S3.  Vault 升級至 v3 (0x03 + IV + AES-256-CBC(aesKey) + HMAC)；
 *      遷移完成後永久關閉 v0/v1/v2 降級路徑（防硬編碼金鑰與未認證繞過）
 * S4.  恆定時間比對、敏感記憶體 zeroize、無偏差隨機索引、No-Store 快取控制
 * S5.  修復 MODE_PIN_LOCKED 無法進入 Recovery、MODE_RC_WIPE 非阻塞長按/取消、
 *      Vault / Config 原子寫檔、WebServer 單次註冊防洩漏與登入凍結修正
 * S6.  TOTP 改採 mbedTLS HMAC-SHA1 (RFC 6238/4226)，DS3231 直接讀取並做
 *      I2C/BCD/12-24h/日曆驗證與抗毛刺濾波，根除時間正確但偶發錯碼問題
 * S7.  volatile 記憶體清除、設定失敗回滾與改 PIN 輪換 Session；HID 強制可列印
 *      ASCII 防按鍵誤觸；帳號改用穩定 ID 與 /edit 動態點擊載入（15 秒自動隱藏）；
 *      OLED 60 秒休眠防烙印與 Web AP 10 分鐘閒置自動關閉
 * -------------------------------------------------------------------
 */

#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
  #define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif

#include <Arduino.h>
#include <atomic>
#include <Wire.h>
#include <RTClib.h>
#include <U8g2lib.h>
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <FS.h>
#include <LittleFS.h>
#include <ArduinoJson.h>
#include <Adafruit_NeoPixel.h>
#include <qrcode.h>
#include <vector>
#include "USB.h"
#include "USBHIDKeyboard.h"
#include "esp_random.h"
#include <Preferences.h>

#include "pin_config.h"
#include "skey_core.h"
#include "fido/ctaphid.h"
#include "fido/fido_usb.h"
#include "fido/cbor.h"
#include "fido/fido_crypto.h"
#include "fido/ctap2.h"
#include "skey_webusb.h"
#include "skey_ble_kbd.h"

class WipingJsonAllocator final : public ArduinoJson::Allocator {
public:
  void* allocate(size_t size) override { return skey::wipingAlloc(size); }
  void deallocate(void* ptr) override { skey::wipingFree(ptr); }
  void* reallocate(void* ptr, size_t new_size) override {
    return skey::wipingRealloc(ptr, new_size);
  }
  static WipingJsonAllocator* instance() {
    static WipingJsonAllocator alloc;
    return &alloc;
  }
};

// ============================================================
// 系統常數
// ============================================================
#define DS3231_I2C_ADDR         0x68
#define LONG_PRESS_MS           600
#define COMBO_DETECT_MS         50
#define PIN_TIMEOUT_MS          30000
#define KBD_SETTLE_MS            50     // 開始輸入前穩定等待（避開馬達/USB 喚醒抖動）
#define KBD_SHIFT_PRE_MS         6      // Shift 先按下再按主鍵
#define KBD_KEY_HOLD_MS          15     // 單鍵按住時間（避免 1ms 脈衝被 OS/瀏覽器漏鍵）
#define KBD_SHIFT_POST_MS        4      // 主鍵放開後再放開 Shift
#define KBD_CHAR_DELAY_MS        20     // 放開後至下一鍵間隔
#define KBD_REPEAT_EXTRA_MS      15     // 連續相同字元（如 11/00）額外間隔
#define KBD_TOTP_CHAR_DELAY_MS   30     // TOTP 6 碼間隔（相容多格自動跳格驗證框）
#define KBD_HID_READY_TIMEOUT_MS 150    // 等待 USB HID endpoint 就緒上限
#define KBD_NUMLOCK_WAIT_MS      100    // 等待主機回報 NumLock LED 切換上限
#define KBD_TAB_DELAY_MS         1000
#define KBD_ENTER_DELAY_MS       4000
#define MAX_PIN_FAIL_PERM       20      // PIN 20 次永久鎖定
#define MAX_RC_FAIL_WIPE        50      // RC 50 次待確認清除
#define MAX_ACCOUNTS            50
#define INDICATOR_MAX           12
#define INDICATOR_X             122
#define INDICATOR_Y0            12
#define INDICATOR_DY            4
#define BRIGHT_LEVELS           5
#define RECOVERY_LEN            12
#define PIN_CHAR_SHOW_MS        3000
#define FILL_DONE_MS            1500
#define WEB_CONNECTED_MS        2000
#define OLED_SLEEP_MS           (60UL * 1000UL)
#define OLED_FIRST_BOOT_SLEEP_MS (3UL * 60UL * 1000UL)
#define WEB_IDLE_TIMEOUT_MS     (10UL * 60UL * 1000UL)
#define SCREEN_PIN_TIME_LOCKED  (-2)
#define SCREEN_RC_TIME_LOCKED   (-3)
#define PIN_CHANGE_SESS_MS      (5UL * 60UL * 1000UL)
#define WEB_SESSION_MS          (30UL * 60UL * 1000UL)
static constexpr unsigned long WEB_SESSION_ABS_MS = 2UL * 60UL * 60UL * 1000UL;

static const uint8_t  BRIGHT_TABLE[BRIGHT_LEVELS] = {51, 102, 153, 204, 255};
static const uint16_t MOTOR_TABLE[BRIGHT_LEVELS]  = {20, 40, 70, 110, 160};

// Serial 條件編譯
#ifdef DEBUG_MODE
  #define DBG_BEGIN()  Serial.begin(921600)
  #define DBG_PRINT(x) Serial.print(x)
#else
  #define DBG_BEGIN()
  #define DBG_PRINT(x)
#endif

// ============================================================
// 型別定義
// ============================================================
#define KEY_VAL_NONE  0
#define KEY_VAL_DEL   7
#define KEY_VAL_BACK  8
#define KEY_VAL_COMBO 9

struct ButtonEvt { uint8_t val; };

#define PIN_LEN 4

enum SystemMode {
  MODE_BROWSE,
  MODE_FILL_MENU,
  MODE_PIN_VERIFY,
  MODE_FILL_DONE,
  MODE_SYS_MENU,
  MODE_PIN_SETTING,
  MODE_PIN_NEW,
  MODE_PIN_CONFIRM,
  MODE_FACTORY_PIN,
  MODE_BKPOL_PIN,
  MODE_FIRST_BOOT,
  MODE_SET_PIN,
  MODE_SET_PIN_CONF,
  MODE_RECOVERY_INPUT,
  MODE_CONFIG,
  MODE_WEB_CONNECTED,
  MODE_PIN_LOCKED,
  MODE_RC_WIPE,
  MODE_FIDO_PROMPT,
  MODE_PASSKEY_LIST,
  MODE_BLE_PAIR_PROMPT,
};

enum FillMode {
  FILL_PW_ONLY,
  FILL_AC_PW_ENTER,
  FILL_AC_PW_TAB,
  FILL_TOTP,
};

enum UsbMode : uint8_t {
  USB_MODE_HYBRID    = 0,
  USB_MODE_FIDO_ONLY = 1,
};

struct Account { uint32_t id; String lb, sc, un, pw; };

struct SystemConfig {
  bool    isInitialized;
  char    masterPin[65];         // PBKDF2-HMAC-SHA256 hex (v2) or SHA-256 hex (v1)
  char    pinSalt[17];           // 16 字元隨機 salt
  uint8_t pinVer;                // 2 = PBKDF2-HMAC-SHA256, 1 = legacy SHA-256
  char    recoveryHash[65];      // PBKDF2-HMAC-SHA256 hex (v2) or legacy SHA-256 hex (v1)
  char    rcSalt[17];            // 16 字元隨機 salt
  uint8_t rcVer;                 // 2 = PBKDF2-HMAC-SHA256, 1 = legacy SHA-256
  uint8_t brightness;
  uint8_t vibration;
  int16_t timezoneOffsetMinutes; // 僅供 OLED 顯示；TOTP 固定使用 UTC epoch
  bool    timeSyncedUtc;         // 校時旗標；RTC 掉電時重置為 false
  uint8_t usbMode;               // 0 = Hybrid (KBD+FIDO), 1 = FIDO-Only
  bool    webUsbNotify;          // true = 回報 WebUSB Landing Page 通知（預設開）
  bool    apFixedMode;           // false = 每次隨機 AP 密碼, true = 固定綁定 AP 密碼
  char    apFixedPwEnc[192];     // 加密儲存的固定 Wi-Fi AP 密碼
  bool    bleKbdEnabled;         // true = 啟用 BLE HID 鍵盤（AutoType，與 Wi-Fi AP 互斥）
};

// ============================================================
// 物件
// ============================================================
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE);
RTC_DS3231        rtc;
static USBHID*         pHid      = nullptr;
static USBHIDKeyboard* pKeyboard = nullptr;
Adafruit_NeoPixel pixel(1, PIN_RGB_LED, NEO_GRB + NEO_KHZ800);
WebServer         server(80);
DNSServer         dnsServer;

// ============================================================
// 全域狀態
// ============================================================
SystemMode currentMode    = MODE_BROWSE;
FillMode   activeFill     = FILL_PW_ONLY;

std::vector<Account> accounts;
int      currentAccIdx = 0;
uint32_t nextAccountId = 1;

uint8_t      deviceMasterKey[32] = {0};
uint8_t      aesKey[32]          = {0};
uint8_t      hmacKey[32]         = {0};
bool         vaultV3Only         = false;
char         wifiPassword[33]    = {0};
SystemConfig cfg;

// PIN 輸入
char          pinBuf[PIN_LEN + 1]    = {0};
int           pinBufIdx              = 0;
char          pinNewBuf[PIN_LEN + 1] = {0};
unsigned long pinInputStart          = 0;
unsigned long pinLastCharTime        = 0;

// 持久化失敗計數與鎖定狀態（本機與 Web 共用）
int           pinFailCount    = 0;
unsigned long pinLockUntil    = 0;
bool          pinLocked       = false;
uint32_t      pinLockEndEpoch = 0;
int           rcFailCount     = 0;
unsigned long rcLockUntil     = 0;
bool          rcWipePending   = false;
bool          rcWipeWaitRelease = false;
uint32_t      rcLockEndEpoch  = 0;

// Web Session 與改 PIN Session
static char          webSessionToken[33]  = {0};
static bool          webSessionValid      = false;
static unsigned long webSessionExpiry     = 0;
static unsigned long webSessionAbsExpiry  = 0;
static char          pinChangeSession[33] = {0};
static unsigned long pinChangeSessExpiry  = 0;
static volatile bool webServerRunning     = false;

// FIDO2 CTAPHID M0 狀態
static volatile bool g_fidoWinkPending    = false;
static SemaphoreHandle_t g_fsMutex        = nullptr;
static SemaphoreHandle_t g_fidoOpMutex    = nullptr; // 鎖順序：g_fidoOpMutex -> g_fsMutex -> g_fidoPromptMux

struct ScopedFidoOpLock {
  bool locked = false;
  ScopedFidoOpLock() {
    if (g_fidoOpMutex) {
      locked = (xSemaphoreTake(g_fidoOpMutex, portMAX_DELAY) == pdTRUE);
    }
  }
  ~ScopedFidoOpLock() {
    if (locked && g_fidoOpMutex) {
      xSemaphoreGive(g_fidoOpMutex);
    }
  }
};

struct ScopedFsLock {
  bool locked = false;
  ScopedFsLock() {
    if (g_fsMutex) {
      locked = (xSemaphoreTake(g_fsMutex, portMAX_DELAY) == pdTRUE);
    }
  }
  ~ScopedFsLock() {
    if (locked && g_fsMutex) {
      xSemaphoreGive(g_fsMutex);
    }
  }
};

// 填入選單
int fillMenuSel = 0;
const int FILL_MENU_COUNT = 4;

// 設定選單
int     sysMenuSel       = 0;
bool    sysMenuEditing   = false;
uint8_t sysEditBackupVal = 0;
enum SysPinAction : uint8_t {
  SYS_PIN_BKPOL     = 0,
  SYS_PIN_USB_MODE  = 1,
  SYS_PIN_AP_PASS   = 2,
  SYS_PIN_BLE_KBD   = 3,
  SYS_PIN_BLE_PAIR  = 4,
  SYS_PIN_BLE_CLEAR = 5,
};
static SysPinAction pendingSysPinAction = SYS_PIN_BKPOL;
static uint8_t      pendingSysPinTarget = 0;
int     passkeySel       = 0;
const int SYS_MENU_COUNT = 13;
static bool activeFillOverBle = false;

// 填入完成提示
unsigned long fillDoneTime  = 0;
String        fillDoneLabel = "";
String        fillDoneMode  = "";

// Recovery Code 輸入
char          rcBuf[RECOVERY_LEN + 1] = {0};
int           rcBufIdx = 0;

// 首次開機
static String s_recoveryCode = "";
static bool   s_rcShown      = false;

// OLED 節流、休眠與工作階段逾時
unsigned long lastActivityMs       = 0;
unsigned long lastWebActivityMs    = 0;
bool          oledAsleep           = false;
volatile bool oledDirty            = true;
unsigned long webConnectedTime     = 0;
uint32_t      lastBrowseDrawnEpoch = 0;
unsigned long lastBrowseRtcRetryMs = 0;
int           lastDrawnMode        = -1;
int           lastDrawnAccIdx      = -1;
uint32_t      lastDrawnLockRem     = 0;
int           lastDrawnWipeRem     = -2;
int           lastDrawnPinSec      = -1;
bool          lastDrawnCharVis     = false;
static uint8_t configPage          = 0;
static int    lastDrawnConfigPage  = -1;
bool          pendingRecoveryReset = false;

// RTC 抗毛刺快取
static uint32_t      lastValidRtcEpoch  = 0;
static unsigned long lastValidRtcMillis = 0;
static unsigned long lastRtcPollMillis  = 0;

// 前向宣告
bool saveConfig();
bool saveAccounts();
void stopWebServer();
void clearPinBuf();
bool isPinChar(uint8_t v);

// ============================================================
// 工具函式
// ============================================================
uint32_t espRngWrap() {
  return esp_random();
}

void fillEspRandom(uint8_t* buf, size_t len) {
  esp_fill_random(buf, len);
}

void zeroString(String& s) {
  if (s.length() > 0) {
    skey::secureZero(const_cast<char*>(s.c_str()), s.length());
  }
  s = "";
}

struct ScopedStringWipe {
  String& s;
  ~ScopedStringWipe() { zeroString(s); }
};

inline void markOledDirty() { oledDirty = true; }
inline void recordActivity() { lastActivityMs = millis(); }
inline void touchWebActivity() {
  unsigned long now = millis();
  lastWebActivityMs = now;
  lastActivityMs = now;
}
inline void wakeOled() {
  if (oledAsleep) {
    u8g2.setPowerSave(0);
    oledAsleep = false;
    oledDirty = true;
    lastDrawnMode = -1;
  }
}
inline void sleepOled() {
  if (!oledAsleep) {
    u8g2.setPowerSave(1);
    oledAsleep = true;
  }
}
inline unsigned long nonZeroMs(unsigned long t) { return (t == 0UL) ? 1UL : t; }

void showFatalError(const char* msg) {
  if (webServerRunning) stopWebServer();
  if (oledAsleep) wakeOled();
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 16, "!! FATAL ERROR !!");
  u8g2.drawStr(2, 32, msg);
  u8g2.drawStr(2, 48, "Please reboot.");
  u8g2.sendBuffer();
  while (true) delay(1000);
}

bool isLockActive(unsigned long lockUntil, unsigned long now) {
  return skey::isTimeActive((uint32_t)lockUntil, (uint32_t)now);
}

uint32_t remainingLockSeconds(unsigned long lockUntil, unsigned long now) {
  if (!skey::isTimeActive((uint32_t)lockUntil, (uint32_t)now)) return 0;
  uint32_t diffMs = (uint32_t)(lockUntil - now);
  return (diffMs + 999UL) / 1000UL;
}

bool writeJsonAtomic(const char* finalPath, const char* tmpPath, JsonDocument& doc) {
  size_t expected = measureJson(doc);
  if (expected == 0) return false;
  ScopedFsLock lock;
  if (LittleFS.exists(tmpPath)) LittleFS.remove(tmpPath);
  File f = LittleFS.open(tmpPath, "w");
  if (!f) return false;
  size_t written = serializeJson(doc, f);
  f.flush();
  size_t fileSize = f.size();
  f.close();
  if (written != expected || fileSize != expected) {
    LittleFS.remove(tmpPath);
    return false;
  }
  if (!LittleFS.rename(tmpPath, finalPath)) {
    LittleFS.remove(tmpPath);
    return false;
  }
  return true;
}

// ============================================================
// 1. DS3231 RTC 安全讀取與時區顯示
// ============================================================
bool readDs3231UtcEpoch(uint32_t& outEpoch) {
  for (int attempt = 0; attempt < 3; ++attempt) {
    Wire.beginTransmission(DS3231_I2C_ADDR);
    Wire.write((uint8_t)0x00);
    if (Wire.endTransmission(attempt > 0) == 0) {
      uint8_t got = Wire.requestFrom((uint8_t)DS3231_I2C_ADDR, (uint8_t)7);
      if (got == 7) {
        uint8_t regs[7];
        for (int i = 0; i < 7; ++i) {
          regs[i] = Wire.available() ? (uint8_t)Wire.read() : 0xFF;
        }
        if (skey::parseDs3231Registers(regs, outEpoch)) {
          return true;
        }
      }
    }
    while (Wire.available()) (void)Wire.read();
    delay(2);
  }
  return false;
}

uint32_t estimatedRtcEpoch(unsigned long nowMs) {
  if (lastValidRtcEpoch == 0) return 0;
  unsigned long elapsedSec = (nowMs - lastValidRtcMillis) / 1000UL;
  return lastValidRtcEpoch + (uint32_t)elapsedSec;
}

bool setRtcUtcEpoch(uint32_t utcTs) {
  rtc.adjust(DateTime(utcTs));
  uint32_t readBack = 0;
  bool readOk = readDs3231UtcEpoch(readBack);
  uint32_t diff = (readBack > utcTs) ? (readBack - utcTs) : (utcTs - readBack);
  if (!readOk || diff > 2UL) {
    return false;
  }
  lastValidRtcEpoch = readBack;
  lastValidRtcMillis = millis();
  lastRtcPollMillis = lastValidRtcMillis;
  return true;
}

uint32_t rtcEpochNow(bool forceFresh = false) {
  unsigned long nowMs = millis();
  if (!forceFresh && lastValidRtcEpoch != 0 && (nowMs - lastRtcPollMillis) < 200UL) {
    return estimatedRtcEpoch(nowMs);
  }
  lastRtcPollMillis = nowMs;

  uint32_t fresh = 0;
  if (readDs3231UtcEpoch(fresh)) {
    if (lastValidRtcEpoch != 0) {
      uint32_t est = estimatedRtcEpoch(nowMs);
      uint32_t diff = (fresh > est) ? (fresh - est) : (est - fresh);
      if (diff > 10UL) {
        uint32_t confirm = 0;
        if (!readDs3231UtcEpoch(confirm)) return est;
        uint32_t cdiff = (confirm > fresh) ? (confirm - fresh) : (fresh - confirm);
        if (cdiff > 2UL) return est;
        fresh = confirm;
      }
    }
    lastValidRtcEpoch = fresh;
    lastValidRtcMillis = nowMs;
    return fresh;
  }

  if (lastValidRtcEpoch != 0) {
    return estimatedRtcEpoch(nowMs);
  }
  return 0;
}

DateTime localDisplayTime(uint32_t utcEpoch) {
  int64_t localEpoch = (int64_t)utcEpoch +
                       (int64_t)cfg.timezoneOffsetMinutes * 60;
  if (localEpoch < 0) localEpoch = 0;
  return DateTime((uint32_t)localEpoch);
}

// ============================================================
// 2. 加密工具與 TOTP
// ============================================================
String encrypt(const String& p) {
  if (p.isEmpty()) return "";
  std::string pt(p.c_str());
  skey::ScopedStdStringWipe wipePt{pt};
  std::string outB64;
  if (!skey::encryptAuthenticated(
          pt, aesKey, hmacKey, 0x03, fillEspRandom, outB64)) {
    return "";
  }
  return String(outB64.c_str());
}

String decrypt(const String& c) {
  if (c.isEmpty()) return "";
  std::string plain;
  if (!skey::decryptVaultFieldCore(
          std::string(c.c_str()), aesKey, hmacKey, deviceMasterKey,
          !vaultV3Only, plain, nullptr)) {
    return "";
  }
  String res(plain.c_str());
  if (!plain.empty()) skey::secureZero(&plain[0], plain.size());
  return res;
}

bool isValidTotpSecret(const String& s) {
  return skey::isValidTotpSecretStr(std::string(s.c_str()));
}

String normalizeTotpSecret(const String& s) {
  std::string norm = skey::normalizeTotpSecretStr(std::string(s.c_str()));
  skey::ScopedStdStringWipe wipeNorm{norm};
  return String(norm.c_str());
}

bool makeTotpCode(const String& secret, uint32_t utcEpoch, String& code) {
  char out[7] = {0};
  std::string secStr(secret.c_str());
  skey::ScopedStdStringWipe wipeSec{secStr};
  if (!skey::generateTotpCode(secStr, utcEpoch, out)) {
    code = "";
    return false;
  }
  code = String(out);
  skey::secureZero(out, sizeof(out));
  return true;
}

// ============================================================
// 3. 設備密鑰、HKDF 與 Vault 版本控制
// ============================================================
void deriveKeys() {
  if (!skey::hkdfSha256(deviceMasterKey, 32, (const uint8_t*)"AES", 3, aesKey, 32) ||
      !skey::hkdfSha256(deviceMasterKey, 32, (const uint8_t*)"HMAC", 4, hmacKey, 32)) {
    showFatalError("Key derive failed");
  }
}

void initDeviceKey() {
  Preferences prefs;
  if (!prefs.begin("skey", false)) showFatalError("NVS init failed");
  size_t len = prefs.getBytes("devkey", deviceMasterKey, 32);
  if (len != 32 && LittleFS.exists("/device.key")) {
    // v1 主密鑰遷移至 NVS 前先保留，避免既有 vault 無法讀取
    File legacyKey = LittleFS.open("/device.key", "r");
    bool readOk = legacyKey && legacyKey.size() == 32 && legacyKey.read(deviceMasterKey, 32) == 32;
    if (legacyKey) legacyKey.close();
    if (!readOk) {
      prefs.end();
      showFatalError("Legacy key err");
    }
    if (prefs.putBytes("devkey", deviceMasterKey, 32) != 32) {
      prefs.end();
      showFatalError("NVS key save fail");
    }
    len = 32;
  }
  if (len != 32) {
    if (prefs.isKey("devkey")) {
      prefs.end();
      showFatalError("NVS key corrupt");
    }
    if (LittleFS.exists("/vault.json") || LittleFS.exists("/config.json") ||
        LittleFS.exists("/vault.restore")) {
      prefs.end();
      showFatalError("Device key lost");
    }
    esp_fill_random(deviceMasterKey, 32);
    if (prefs.putBytes("devkey", deviceMasterKey, 32) != 32) {
      prefs.end();
      showFatalError("NVS key save fail");
    }
  }
  vaultV3Only = (prefs.getUChar("vaultVer", 0) >= 3);
  prefs.end();
  if (LittleFS.exists("/device.key")) LittleFS.remove("/device.key");
  deriveKeys();
}

// ============================================================
// 4. PIN / Recovery Code PBKDF2 與持久化失敗計數
// ============================================================
void generateRandomSalt(char outSalt[17]) {
  const char* chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (int i = 0; i < 16; i++) {
    outSalt[i] = chars[skey::randomIndex(36, espRngWrap)];
  }
  outSalt[16] = '\0';
}

void setNewPin(const char* newPin) {
  generateRandomSalt(cfg.pinSalt);
  uint8_t dk[32] = {0};
  if (!skey::pbkdf2HmacSha256(
          reinterpret_cast<const uint8_t*>(newPin), strlen(newPin),
          reinterpret_cast<const uint8_t*>(cfg.pinSalt), strlen(cfg.pinSalt),
          skey::PBKDF2_ITERS, dk, sizeof(dk))) {
    showFatalError("PIN KDF failed");
  }
  std::string hex = skey::bytesToHex(dk, sizeof(dk));
  skey::secureZero(dk, sizeof(dk));
  strncpy(cfg.masterPin, hex.c_str(), 64);
  cfg.masterPin[64] = '\0';
  cfg.pinVer = 2;
  if (!hex.empty()) skey::secureZero(&hex[0], hex.size());
}

void setNewRecoveryHash(const String& rc) {
  generateRandomSalt(cfg.rcSalt);
  uint8_t dk[32] = {0};
  if (!skey::pbkdf2HmacSha256(
          reinterpret_cast<const uint8_t*>(rc.c_str()), rc.length(),
          reinterpret_cast<const uint8_t*>(cfg.rcSalt), strlen(cfg.rcSalt),
          skey::PBKDF2_ITERS, dk, sizeof(dk))) {
    showFatalError("RC KDF failed");
  }
  std::string hex = skey::bytesToHex(dk, sizeof(dk));
  skey::secureZero(dk, sizeof(dk));
  strncpy(cfg.recoveryHash, hex.c_str(), 64);
  cfg.recoveryHash[64] = '\0';
  cfg.rcVer = 2;
  if (!hex.empty()) skey::secureZero(&hex[0], hex.size());
}

bool commitNewPin(const char* newPin, bool markInitialized = false) {
  char prevMasterPin[65];
  char prevPinSalt[17];
  uint8_t prevPinVer = cfg.pinVer;
  bool prevInit = cfg.isInitialized;
  memcpy(prevMasterPin, cfg.masterPin, sizeof(prevMasterPin));
  memcpy(prevPinSalt, cfg.pinSalt, sizeof(prevPinSalt));

  setNewPin(newPin);
  if (markInitialized) cfg.isInitialized = true;
  bool ok = saveConfig();
  if (!ok) {
    memcpy(cfg.masterPin, prevMasterPin, sizeof(prevMasterPin));
    memcpy(cfg.pinSalt, prevPinSalt, sizeof(prevPinSalt));
    cfg.pinVer = prevPinVer;
    cfg.isInitialized = prevInit;
  }
  skey::secureZero(prevMasterPin, sizeof(prevMasterPin));
  skey::secureZero(prevPinSalt, sizeof(prevPinSalt));
  return ok;
}

bool verifyPinString(String pin) {
  ScopedStringWipe wipePin{pin};
  pin.toUpperCase();
  if (pin.length() != PIN_LEN) return false;
  for (int i = 0; i < PIN_LEN; i++) {
    if (!isPinChar((uint8_t)pin[i])) return false;
  }
  size_t storedLen = strlen(cfg.masterPin);
  if (storedLen != 64) return false;

  if (cfg.pinVer >= 2) {
    uint8_t dk[32] = {0};
    if (!skey::pbkdf2HmacSha256(
            reinterpret_cast<const uint8_t*>(pin.c_str()), pin.length(),
            reinterpret_cast<const uint8_t*>(cfg.pinSalt), strlen(cfg.pinSalt),
            skey::PBKDF2_ITERS, dk, sizeof(dk))) {
      return false;
    }
    std::string hex = skey::bytesToHex(dk, sizeof(dk));
    skey::secureZero(dk, sizeof(dk));
    bool ok = skey::ctEqualBytes(hex.c_str(), hex.size(), cfg.masterPin, storedLen);
    if (!hex.empty()) skey::secureZero(&hex[0], hex.size());
    return ok;
  }

  // Legacy v1 SHA-256(salt + pin) 驗證通過後立即升級為 PBKDF2
  String salted = String(cfg.pinSalt) + pin;
  ScopedStringWipe wipeSalted{salted};
  std::string hex = skey::sha256HexBytes(
      reinterpret_cast<const uint8_t*>(salted.c_str()), salted.length());
  zeroString(salted);
  bool ok = skey::ctEqualBytes(hex.c_str(), hex.size(), cfg.masterPin, storedLen);
  if (!hex.empty()) skey::secureZero(&hex[0], hex.size());
  if (ok) {
    commitNewPin(pin.c_str(), false);
  }
  return ok;
}

bool verifyPin() {
  return verifyPinString(String(pinBuf));
}

bool verifyRecoveryString(const String& rc) {
  if (rc.length() != RECOVERY_LEN) return false;
  for (int i = 0; i < RECOVERY_LEN; i++) {
    if (!isPinChar((uint8_t)rc[i])) return false;
  }
  size_t storedLen = strlen(cfg.recoveryHash);
  if (storedLen != 64) return false;

  if (cfg.rcVer >= 2) {
    uint8_t dk[32] = {0};
    if (!skey::pbkdf2HmacSha256(
            reinterpret_cast<const uint8_t*>(rc.c_str()), rc.length(),
            reinterpret_cast<const uint8_t*>(cfg.rcSalt), strlen(cfg.rcSalt),
            skey::PBKDF2_ITERS, dk, sizeof(dk))) {
      return false;
    }
    std::string hex = skey::bytesToHex(dk, sizeof(dk));
    skey::secureZero(dk, sizeof(dk));
    bool ok = skey::ctEqualBytes(hex.c_str(), hex.size(), cfg.recoveryHash, storedLen);
    if (!hex.empty()) skey::secureZero(&hex[0], hex.size());
    return ok;
  }

  // Legacy unsalted SHA-256(rc) 驗證通過後立即升級為加鹽 PBKDF2
  std::string hex = skey::sha256HexBytes(
      reinterpret_cast<const uint8_t*>(rc.c_str()), rc.length());
  bool ok = skey::ctEqualBytes(hex.c_str(), hex.size(), cfg.recoveryHash, storedLen);
  if (!hex.empty()) skey::secureZero(&hex[0], hex.size());
  if (ok) {
    char prevHash[65];
    char prevSalt[17];
    uint8_t prevVer = cfg.rcVer;
    memcpy(prevHash, cfg.recoveryHash, sizeof(prevHash));
    memcpy(prevSalt, cfg.rcSalt, sizeof(prevSalt));
    setNewRecoveryHash(rc);
    if (!saveConfig()) {
      memcpy(cfg.recoveryHash, prevHash, sizeof(prevHash));
      memcpy(cfg.rcSalt, prevSalt, sizeof(prevSalt));
      cfg.rcVer = prevVer;
    }
    skey::secureZero(prevHash, sizeof(prevHash));
    skey::secureZero(prevSalt, sizeof(prevSalt));
  }
  return ok;
}

bool saveFailCounts() {
  ScopedFsLock lock;
  Preferences prefs;
  if (!prefs.begin("skey", false)) return false;
  bool ok = (prefs.putInt("pinFail",     pinFailCount)    == sizeof(int32_t)) &&
            (prefs.putBool("pinLocked",  pinLocked)       == 1U) &&
            (prefs.putUInt("pinLockEnd", pinLockEndEpoch) == sizeof(uint32_t)) &&
            (prefs.putInt("rcFail",      rcFailCount)     == sizeof(int32_t)) &&
            (prefs.putUInt("rcLockEnd",  rcLockEndEpoch)  == sizeof(uint32_t)) &&
            (prefs.putBool("rcWipe",     rcWipePending)   == 1U);
  prefs.end();
  return ok;
}

void loadFailCounts(bool rtcPowerLost = false) {
  Preferences prefs;
  if (!prefs.begin("skey", true)) showFatalError("NVS lock read err");
  pinFailCount    = prefs.getInt("pinFail",    0);
  pinLocked       = prefs.getBool("pinLocked", false);
  pinLockEndEpoch = prefs.getUInt("pinLockEnd", 0);
  rcFailCount     = prefs.getInt("rcFail",     0);
  rcLockEndEpoch  = prefs.getUInt("rcLockEnd", 0);
  rcWipePending   = prefs.getBool("rcWipe",    false);
  prefs.end();

  if (rcWipePending) rcWipeWaitRelease = true;

  uint32_t now = rtcEpochNow(true);
  uint32_t effectiveNow = rtcPowerLost ? 0U : now;
  bool dirty = false;

  uint32_t pinRemSec = skey::clampRemainingLockSec(pinLockEndEpoch, effectiveNow, pinFailCount);
  if (pinRemSec > 0) {
    pinLockUntil = nonZeroMs(millis() + (unsigned long)pinRemSec * 1000UL);
    if (now > 0) {
      uint32_t anchored = skey::computeLockEndEpoch(now, pinRemSec);
      if (pinLockEndEpoch != anchored &&
          (rtcPowerLost || pinLockEndEpoch == skey::LOCK_EPOCH_UNAVAILABLE || pinLockEndEpoch > anchored)) {
        pinLockEndEpoch = anchored;
        dirty = true;
      }
    }
  } else {
    if (pinLockEndEpoch != 0) {
      pinLockEndEpoch = 0;
      dirty = true;
    }
    pinLockUntil = 0;
  }

  uint32_t rcRemSec = skey::clampRemainingLockSec(rcLockEndEpoch, effectiveNow, rcFailCount);
  if (rcRemSec > 0) {
    rcLockUntil = nonZeroMs(millis() + (unsigned long)rcRemSec * 1000UL);
    if (now > 0) {
      uint32_t anchored = skey::computeLockEndEpoch(now, rcRemSec);
      if (rcLockEndEpoch != anchored &&
          (rtcPowerLost || rcLockEndEpoch == skey::LOCK_EPOCH_UNAVAILABLE || rcLockEndEpoch > anchored)) {
        rcLockEndEpoch = anchored;
        dirty = true;
      }
    }
  } else {
    if (rcLockEndEpoch != 0) {
      rcLockEndEpoch = 0;
      dirty = true;
    }
    rcLockUntil = 0;
  }

  if (dirty && !saveFailCounts()) {
    if (pinLockEndEpoch != 0 || rcLockEndEpoch != 0) {
      showFatalError("NVS lock save err");
    }
  }
}

void setPinLock(unsigned long lockMs) {
  if (lockMs == 0) return;
  pinLockUntil = nonZeroMs(millis() + lockMs);
  uint32_t nowEp = rtcEpochNow(true);
  uint32_t sec = (uint32_t)((lockMs + 999UL) / 1000UL);
  pinLockEndEpoch = skey::computeLockEndEpoch(nowEp, sec);
}

void setRcLock(unsigned long lockMs) {
  if (lockMs == 0) return;
  rcLockUntil = nonZeroMs(millis() + lockMs);
  uint32_t nowEp = rtcEpochNow(true);
  uint32_t sec = (uint32_t)((lockMs + 999UL) / 1000UL);
  rcLockEndEpoch = skey::computeLockEndEpoch(nowEp, sec);
}

static bool canRunBleKbd() {
  return cfg.bleKbdEnabled && cfg.isInitialized && !pinLocked && !rcWipePending &&
         !isLockActive(pinLockUntil, millis()) && !webServerRunning;
}

void notePinSuccess() {
  bool dirty = (pinFailCount != 0 || pinLocked || pinLockEndEpoch != 0);
  pinFailCount = 0;
  pinLocked = false;
  pinLockUntil = 0;
  pinLockEndEpoch = 0;
  if (dirty) saveFailCounts();
  if (canRunBleKbd() && !skeyBleKbdIsRunning()) {
    skeyBleKbdStart();
  }
}

void invalidateWebSession();
static void invalidateWebUsbSession();
static void setFidoPromptAllowed(bool allowed);

void notePinFailure() {
  pinFailCount++;
  uint32_t lockMs = skey::getLockMs(pinFailCount);
  if (lockMs > 0) setPinLock(lockMs);
  if (pinFailCount >= MAX_PIN_FAIL_PERM) pinLocked = true;
  if (!saveFailCounts()) showFatalError("NVS lock save err");
  if (lockMs > 0 || pinLocked) {
    invalidateWebSession();
    invalidateWebUsbSession();
    setFidoPromptAllowed(false);
    skeyBleKbdCancelPairPrompt();
    skeyBleKbdStop();
  }
}

void clearRcFailCounts() {
  bool dirty = (rcFailCount != 0 || rcLockEndEpoch != 0 || rcWipePending);
  rcFailCount = 0;
  rcLockUntil = 0;
  rcLockEndEpoch = 0;
  rcWipePending = false;
  rcWipeWaitRelease = false;
  if (dirty) saveFailCounts();
}

void noteRcFailure() {
  rcFailCount++;
  uint32_t lockMs = skey::getLockMs(rcFailCount);
  if (lockMs > 0) setRcLock(lockMs);
  if (rcFailCount >= MAX_RC_FAIL_WIPE) {
    rcWipePending = true;
    rcWipeWaitRelease = true;
    skeyBleKbdCancelPairPrompt(false);
    skeyBleKbdStop();
  }
  if (!saveFailCounts()) showFatalError("NVS lock save err");
}

// ============================================================
// 5. 設定讀寫（原子寫入）
// ============================================================
bool saveConfig() {
  JsonDocument doc(WipingJsonAllocator::instance());
  doc["init"]   = cfg.isInitialized;
  doc["pin"]    = String(cfg.masterPin);
  doc["salt"]   = String(cfg.pinSalt);
  doc["pinVer"] = cfg.pinVer;
  doc["rHash"]  = String(cfg.recoveryHash);
  doc["rcSalt"] = String(cfg.rcSalt);
  doc["rcVer"]  = cfg.rcVer;
  doc["bright"] = cfg.brightness;
  doc["vib"]    = cfg.vibration;
  doc["tzMin"]   = cfg.timezoneOffsetMinutes;
  doc["tSync"]   = cfg.timeSyncedUtc;
  doc["usbMode"] = cfg.usbMode;
  doc["wusbNotify"] = cfg.webUsbNotify;
  doc["apFixed"] = cfg.apFixedMode;
  doc["apPwEnc"] = String(cfg.apFixedPwEnc);
  doc["bleKbd"]  = cfg.bleKbdEnabled;
  return writeJsonAtomic("/config.json", "/config.tmp", doc);
}

void loadConfig() {
  cfg.isInitialized = false;
  memset(cfg.masterPin,    0, sizeof(cfg.masterPin));
  memset(cfg.pinSalt,      0, sizeof(cfg.pinSalt));
  cfg.pinVer = 2;
  memset(cfg.recoveryHash, 0, sizeof(cfg.recoveryHash));
  memset(cfg.rcSalt,       0, sizeof(cfg.rcSalt));
  cfg.rcVer = 2;
  cfg.brightness = 2;
  cfg.vibration = 2;
  cfg.timezoneOffsetMinutes = 0;
  cfg.timeSyncedUtc = false;
  cfg.usbMode = USB_MODE_HYBRID;
  cfg.webUsbNotify = true;
  cfg.apFixedMode = false;
  memset(cfg.apFixedPwEnc, 0, sizeof(cfg.apFixedPwEnc));
  cfg.bleKbdEnabled = false;

  if (!LittleFS.exists("/config.json")) return;
  File f = LittleFS.open("/config.json", "r");
  if (!f) showFatalError("Config open fail");
  JsonDocument doc(WipingJsonAllocator::instance());
  if (deserializeJson(doc, f) != DeserializationError::Ok || !doc.is<JsonObject>()) {
    f.close();
    showFatalError("Config corrupt");
  }
  f.close();

  cfg.isInitialized = doc["init"] | false;
  String pin   = doc["pin"]    | "";
  ScopedStringWipe wipePin{pin};
  String salt  = doc["salt"]   | "";
  String rh    = doc["rHash"]  | "";
  String rSalt = doc["rcSalt"] | "";
  strncpy(cfg.masterPin,    pin.c_str(),   64); cfg.masterPin[64]    = '\0';
  strncpy(cfg.pinSalt,      salt.c_str(),  16); cfg.pinSalt[16]      = '\0';
  strncpy(cfg.recoveryHash, rh.c_str(),    64); cfg.recoveryHash[64] = '\0';
  strncpy(cfg.rcSalt,       rSalt.c_str(), 16); cfg.rcSalt[16]       = '\0';

  uint8_t pv = doc["pinVer"] | 0;
  if (pv == 2) cfg.pinVer = 2;
  else if (pin.length() == 64 && !salt.isEmpty()) cfg.pinVer = 1;
  else cfg.pinVer = 2;

  uint8_t rv = doc["rcVer"] | 0;
  if (rv == 2 && !rSalt.isEmpty()) cfg.rcVer = 2;
  else if (rh.length() == 64) cfg.rcVer = 1;
  else cfg.rcVer = 2;

  int b = doc["bright"] | 2;
  int v = doc["vib"]    | 2;
  int tz = doc["tzMin"] | 0;
  int um = doc["usbMode"] | (int)USB_MODE_HYBRID;
  cfg.brightness = (b >= 0 && b < BRIGHT_LEVELS) ? (uint8_t)b : 2;
  cfg.vibration  = (v >= 0 && v < BRIGHT_LEVELS) ? (uint8_t)v : 2;
  cfg.timezoneOffsetMinutes = (tz >= -720 && tz <= 840) ? (int16_t)tz : 0;
  cfg.timeSyncedUtc = doc["tSync"] | false;
  cfg.usbMode = (um == (int)USB_MODE_FIDO_ONLY) ? (uint8_t)USB_MODE_FIDO_ONLY : (uint8_t)USB_MODE_HYBRID;
  cfg.webUsbNotify = doc["wusbNotify"] | true;
  cfg.apFixedMode = doc["apFixed"] | false;
  String apEnc = doc["apPwEnc"] | "";
  strncpy(cfg.apFixedPwEnc, apEnc.c_str(), sizeof(cfg.apFixedPwEnc) - 1);
  cfg.apFixedPwEnc[sizeof(cfg.apFixedPwEnc) - 1] = '\0';
  cfg.bleKbdEnabled = doc["bleKbd"] | false;

  if (cfg.isInitialized && pin.length() == PIN_LEN && salt.isEmpty()) {
    if (!commitNewPin(pin.c_str(), false)) showFatalError("PIN upgrade fail");
  }
  if (cfg.isInitialized && (strlen(cfg.masterPin) != 64 || strlen(cfg.pinSalt) == 0)) {
    showFatalError("Config invalid");
  }
}

void applyBrightness() { u8g2.setContrast(BRIGHT_TABLE[cfg.brightness]); }

void generateWifiPassword() {
  const char* chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
  uint32_t len = (uint32_t)strlen(chars);
  for (int i = 0; i < 8; i++) {
    wifiPassword[i] = chars[skey::randomIndex(len, espRngWrap)];
  }
  wifiPassword[8] = '\0';
}

static String escapeWifiQr(const char* in) {
  String out;
  if (!in) return out;
  for (size_t i = 0; in[i] != '\0'; ++i) {
    char c = in[i];
    if (c == '\\' || c == ';' || c == ',' || c == '"' || c == ':') out += '\\';
    out += c;
  }
  return out;
}

static bool validateApWifiPassword(const String& pw) {
  if (pw.length() < 8 || pw.length() > 20) return false;
  if (!skey::isPrintableAscii(std::string(pw.c_str()))) return false;
  // QR Version 3-L (53B) 扣除 "WIFI:S:SKey-Admin;T:WPA;P:" + ";;" 後最多容納 25B 轉義後密碼
  String esc = escapeWifiQr(pw.c_str());
  ScopedStringWipe wipeEsc{esc};
  return esc.length() <= 25;
}

static bool setFixedWifiPassword(const String& plainPw) {
  if (!validateApWifiPassword(plainPw)) return false;
  String enc = encrypt(plainPw);
  if (enc.isEmpty() || enc.length() >= sizeof(cfg.apFixedPwEnc)) return false;
  bool prevMode = cfg.apFixedMode;
  char prevEnc[sizeof(cfg.apFixedPwEnc)];
  memcpy(prevEnc, cfg.apFixedPwEnc, sizeof(prevEnc));
  cfg.apFixedMode = true;
  strncpy(cfg.apFixedPwEnc, enc.c_str(), sizeof(cfg.apFixedPwEnc) - 1);
  cfg.apFixedPwEnc[sizeof(cfg.apFixedPwEnc) - 1] = '\0';
  if (!saveConfig()) {
    cfg.apFixedMode = prevMode;
    memcpy(cfg.apFixedPwEnc, prevEnc, sizeof(cfg.apFixedPwEnc));
    skey::secureZero(prevEnc, sizeof(prevEnc));
    return false;
  }
  skey::secureZero(prevEnc, sizeof(prevEnc));
  return true;
}

static bool clearFixedWifiPassword() {
  bool prevMode = cfg.apFixedMode;
  char prevEnc[sizeof(cfg.apFixedPwEnc)];
  memcpy(prevEnc, cfg.apFixedPwEnc, sizeof(prevEnc));
  cfg.apFixedMode = false;
  skey::secureZero(cfg.apFixedPwEnc, sizeof(cfg.apFixedPwEnc));
  if (!saveConfig()) {
    cfg.apFixedMode = prevMode;
    memcpy(cfg.apFixedPwEnc, prevEnc, sizeof(cfg.apFixedPwEnc));
    skey::secureZero(prevEnc, sizeof(prevEnc));
    return false;
  }
  skey::secureZero(prevEnc, sizeof(prevEnc));
  return true;
}

String generateRecoveryCode() {
  const char* chars = "123ABC";
  String code = "";
  for (int i = 0; i < RECOVERY_LEN; i++) {
    code += chars[skey::randomIndex(6, espRngWrap)];
  }
  return code;
}

// ============================================================
// 6. 帳號讀寫（一次性遷移至 v3 後鎖定）
// ============================================================
bool markVaultV3Only() {
  Preferences prefs;
  if (!prefs.begin("skey", false)) return false;
  bool ok = (prefs.putUChar("vaultVer", 3) == 1U) && (prefs.getUChar("vaultVer", 0) >= 3);
  prefs.end();
  if (ok) vaultV3Only = true;
  return ok;
}

uint32_t allocateAccountId() {
  while (true) {
    uint32_t cand = nextAccountId++;
    if (nextAccountId == 0) nextAccountId = 1;
    if (cand == 0) continue;
    bool used = false;
    for (const auto& a : accounts) {
      if (a.id == cand) { used = true; break; }
    }
    if (!used) return cand;
  }
}

void loadAccounts() {
  accounts.clear();
  nextAccountId = 1;
  if (!LittleFS.exists("/vault.json")) {
    if (!vaultV3Only && !markVaultV3Only()) {
      showFatalError("NVS vaultVer fail");
    }
    return;
  }
  File f = LittleFS.open("/vault.json", "r");
  if (!f) showFatalError("Vault open fail");
  JsonDocument doc(WipingJsonAllocator::instance());
  if (deserializeJson(doc, f) != DeserializationError::Ok || !doc.is<JsonArray>()) {
    f.close();
    showFatalError("Vault corrupt");
  }
  f.close();

  uint32_t maxId = 0;
  for (JsonObject o : doc.as<JsonArray>()) {
    if ((int)accounts.size() >= MAX_ACCOUNTS) break;
    uint32_t id = o["id"] | (uint32_t)0;
    if (id != 0) {
      for (const auto& existing : accounts) {
        if (existing.id == id) { id = 0; break; }
      }
    }
    if (id > maxId) maxId = id;
    String lb = o["lb"] | "";
    String sc = o["sc"] | "";
    String un = o["un"] | "";
    String pw = o["pw"] | "";
    accounts.push_back({id, lb, sc, un, pw});
  }
  nextAccountId = (maxId == 0xFFFFFFFFU) ? 1U : (maxId + 1U);
  for (auto& a : accounts) {
    if (a.id == 0) a.id = allocateAccountId();
  }

  if (!vaultV3Only) {
    bool needUpgrade = false;
    bool allDecodedOk = true;
    auto tryUpgrade = [&](String& field) {
      if (field.isEmpty()) return;
      std::string plain;
      bool fieldNeedsMigration = false;
      if (skey::decryptVaultFieldCore(
              std::string(field.c_str()), aesKey, hmacKey, deviceMasterKey,
              true, plain, &fieldNeedsMigration)) {
        if (fieldNeedsMigration) {
          String upgraded = encrypt(String(plain.c_str()));
          if (!upgraded.isEmpty()) {
            field = upgraded;
            needUpgrade = true;
          } else {
            allDecodedOk = false;
          }
        }
        if (!plain.empty()) skey::secureZero(&plain[0], plain.size());
      } else {
        allDecodedOk = false;
      }
    };
    for (auto& a : accounts) {
      tryUpgrade(a.lb);
      tryUpgrade(a.sc);
      tryUpgrade(a.un);
      tryUpgrade(a.pw);
    }
    bool savedOk = true;
    if (needUpgrade) {
      savedOk = saveAccounts();
    }
    if (allDecodedOk && savedOk) {
      if (!markVaultV3Only()) {
        showFatalError("NVS vaultVer fail");
      }
    }
  }
}

bool saveAccountsListTo(const std::vector<Account>& list, const char* finalPath, const char* tmpPath) {
  JsonDocument doc(WipingJsonAllocator::instance());
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& a : list) {
    JsonObject o = arr.add<JsonObject>();
    o["id"] = a.id;
    o["lb"] = a.lb;
    o["sc"] = a.sc;
    o["un"] = a.un;
    o["pw"] = a.pw;
  }
  return writeJsonAtomic(finalPath, tmpPath, doc);
}

bool saveAccounts() {
  return saveAccountsListTo(accounts, "/vault.json", "/vault.tmp");
}

// ============================================================
// 7. 反饋與 HID
// ============================================================
void feedback(int ms, uint32_t color) {
  int vms = MOTOR_TABLE[cfg.vibration];
  digitalWrite(PIN_MOTOR, HIGH);
  if (color) { pixel.setPixelColor(0, color); pixel.show(); }
  delay(min(ms, vms));
  digitalWrite(PIN_MOTOR, LOW);
  if (ms > vms && color) delay(ms - vms);
  pixel.setPixelColor(0, 0); pixel.show();
}

static volatile uint8_t hostHidLeds = 0;
static volatile bool numLockProbeFailed = false;
static volatile bool webUsbResetPending = false;

static volatile bool g_usbHostMounted = false;

static void usbHidEventCallback(void* arg, esp_event_base_t event_base,
                                int32_t event_id, void* event_data) {
  (void)arg;
  if (event_base == ARDUINO_USB_EVENTS) {
    if (event_id == ARDUINO_USB_STARTED_EVENT ||
        event_id == ARDUINO_USB_STOPPED_EVENT) {
      hostHidLeds = 0;
      numLockProbeFailed = false;
      g_usbHostMounted = (event_id == ARDUINO_USB_STARTED_EVENT);
      if (event_id == ARDUINO_USB_STOPPED_EVENT) {
        webUsbResetPending = true;
      }
    }
  } else if (event_base == ARDUINO_USB_HID_KEYBOARD_EVENTS) {
    if (event_id == ARDUINO_USB_HID_KEYBOARD_LED_EVENT && event_data) {
      const auto* data = static_cast<const arduino_usb_hid_keyboard_event_data_t*>(event_data);
      hostHidLeds = data->leds;
      if ((data->leds & LED_NUMLOCK) != 0) {
        numLockProbeFailed = false;
      }
    }
  }
}

bool waitHidReady(uint32_t timeoutMs = KBD_HID_READY_TIMEOUT_MS) {
  if (!pHid) return false;
  unsigned long start = millis();
  while (!pHid->ready()) {
    if ((unsigned long)(millis() - start) >= timeoutMs) return false;
    delay(1);
  }
  return true;
}

static bool isBleAutoTypeActive() {
  return cfg.bleKbdEnabled && skeyBleKbdIsConnected();
}

static bool isUsbAutoTypeAvailable() {
  return cfg.usbMode != USB_MODE_FIDO_ONLY && pHid != nullptr &&
         (g_usbHostMounted || pHid->ready());
}

bool sendHidKeyboardReport(uint8_t modifiers, uint8_t keycode, bool overBle) {
  if (overBle) {
    return skeyBleKbdSendReport(modifiers, keycode);
  }
  if (!pHid) return false;
  hid_keyboard_report_t report = {};
  report.modifier = modifiers;
  report.keycode[0] = keycode;
  for (int attempt = 0; attempt < 3; ++attempt) {
    if (!waitHidReady()) return false;
    if (pHid->SendReport(HID_REPORT_ID_KEYBOARD, &report, sizeof(report), 100)) {
      return true;
    }
    delay(5);
  }
  return false;
}

bool sendHidReleaseAll(bool overBle) {
  return sendHidKeyboardReport(0, 0, overBle);
}

bool sendHidKeyTap(uint8_t modifiers, uint8_t keycode, uint8_t postDelayMs, bool overBle) {
  if (modifiers != 0) {
    if (!sendHidKeyboardReport(modifiers, 0, overBle)) {
      sendHidReleaseAll(overBle);
      return false;
    }
    delay(KBD_SHIFT_PRE_MS);
  }
  if (!sendHidKeyboardReport(modifiers, keycode, overBle)) {
    sendHidReleaseAll(overBle);
    return false;
  }
  delay(KBD_KEY_HOLD_MS);
  if (modifiers != 0) {
    if (!sendHidKeyboardReport(modifiers, 0, overBle)) {
      sendHidReleaseAll(overBle);
      return false;
    }
    delay(KBD_SHIFT_POST_MS);
  }
  if (!sendHidReleaseAll(overBle)) return false;
  if (postDelayMs > 0) delay(postDelayMs);
  return true;
}

bool sendStringReliable(const String& s, uint8_t charDelay, bool overBle) {
  if (s.isEmpty() || !skey::isPrintableAscii(std::string(s.c_str()))) return false;
  if (overBle && charDelay < 25) charDelay = 25;
  delay(KBD_SETTLE_MS);
  if (!sendHidReleaseAll(overBle)) return false;
  delay(15);
  bool capsOn = overBle ? ((skeyBleKbdGetHostLeds() & LED_CAPSLOCK) != 0)
                        : ((hostHidLeds & LED_CAPSLOCK) != 0);
  unsigned int n = (unsigned int)s.length();
  for (unsigned int i = 0; i < n; ++i) {
    skey::HidKeyStroke stroke;
    if (!skey::asciiToHidKey(s[i], stroke, capsOn)) {
      sendHidReleaseAll(overBle);
      return false;
    }
    int gapInt = (int)charDelay;
    if (i + 1U < n && s[i + 1U] == s[i]) {
      gapInt = min(255, gapInt + KBD_REPEAT_EXTRA_MS);
    }
    if (!sendHidKeyTap(stroke.modifiers, stroke.keycode, (uint8_t)gapInt, overBle)) {
      sendHidReleaseAll(overBle);
      return false;
    }
  }
  return true;
}

bool sendTotpReliable(const String& code, uint8_t charDelay, bool overBle) {
  if (code.isEmpty()) return false;
  unsigned int n = (unsigned int)code.length();
  for (unsigned int i = 0; i < n; ++i) {
    if (code[i] < '0' || code[i] > '9') return false;
  }

  delay(KBD_SETTLE_MS);
  if (!sendHidReleaseAll(overBle)) return false;
  delay(15);

  bool useKeypad = !overBle && ((hostHidLeds & LED_NUMLOCK) != 0);
  bool toggledNumLock = false;
  if (!overBle && !useKeypad && !numLockProbeFailed) {
    if (!sendHidKeyTap(0, HID_KEY_NUM_LOCK, 0, false)) {
      sendHidReleaseAll(false);
      return false;
    }
    unsigned long waitStart = millis();
    while ((hostHidLeds & LED_NUMLOCK) == 0 &&
           (unsigned long)(millis() - waitStart) < KBD_NUMLOCK_WAIT_MS) {
      delay(2);
    }
    if ((hostHidLeds & LED_NUMLOCK) != 0) {
      useKeypad = true;
      toggledNumLock = true;
      delay(20);
    } else {
      numLockProbeFailed = true;
      delay(15);
    }
  }

  bool allOk = true;
  for (unsigned int i = 0; i < n; ++i) {
    skey::HidKeyStroke stroke;
    bool mapped = useKeypad ? skey::digitToHidKeypadKey(code[i], stroke)
                            : skey::asciiToHidKey(code[i], stroke, false);
    if (!mapped) {
      sendHidReleaseAll(overBle);
      allOk = false;
      break;
    }
    int gapInt = (int)charDelay;
    if (i + 1U < n && code[i + 1U] == code[i]) {
      gapInt = min(255, gapInt + KBD_REPEAT_EXTRA_MS);
    }
    if (!sendHidKeyTap(stroke.modifiers, stroke.keycode, (uint8_t)gapInt, overBle)) {
      sendHidReleaseAll(overBle);
      allOk = false;
      break;
    }
  }

  if (toggledNumLock) {
    sendHidKeyTap(0, HID_KEY_NUM_LOCK, 15, false);
  }
  return allOk;
}

// ============================================================
// 7B. FIDO2 CTAPHID + CTAP2.1 M1/M2 任務（獨立命名空間與 OLED 確認）
// ============================================================
struct FidoPromptState {
  bool     active     = false;
  uint32_t seq        = 0;
  uint8_t  op         = 0;
  char     rpId[65]   = {0};
  char     userName[65] = {0};
  uint32_t deadlineMs = 0;
  int8_t   result     = -1; // -1 pending, 0 approved, 1 denied
};

struct FidoPromptSnapshot {
  bool     active     = false;
  uint32_t seq        = 0;
  uint8_t  op         = 0;
  char     rpId[65]   = {0};
  char     userName[65] = {0};
  uint32_t deadlineMs = 0;
};

static portMUX_TYPE          g_fidoPromptMux = portMUX_INITIALIZER_UNLOCKED;
static FidoPromptState       g_fidoPromptState;
static std::atomic<bool>     g_fidoClearCachesPending{false};
static std::atomic<bool>     g_fidoClearAuthPending{false};
static std::atomic<bool>     g_fidoBusyExternal{false};
static std::atomic<bool>     g_webUsbPromptActive{false};
static std::atomic<bool>     g_fidoPromptAllowed{false};
static std::atomic<bool>     webUsbRestoreFido{false};
static skey::fido::CtapHid   g_ctapHid;

static void snapshotFidoPrompt(FidoPromptSnapshot& out) {
  portENTER_CRITICAL(&g_fidoPromptMux);
  out.active = g_fidoPromptState.active;
  out.seq = g_fidoPromptState.seq;
  out.op = g_fidoPromptState.op;
  memcpy(out.rpId, g_fidoPromptState.rpId, sizeof(out.rpId));
  memcpy(out.userName, g_fidoPromptState.userName, sizeof(out.userName));
  out.deadlineMs = g_fidoPromptState.deadlineMs;
  portEXIT_CRITICAL(&g_fidoPromptMux);
}

static bool submitFidoPromptResult(uint32_t expectedSeq, int8_t decision) {
  bool ok = false;
  portENTER_CRITICAL(&g_fidoPromptMux);
  if (g_fidoPromptState.active && g_fidoPromptState.seq == expectedSeq) {
    g_fidoPromptState.result = decision;
    g_fidoPromptState.active = false;
    ok = true;
  }
  portEXIT_CRITICAL(&g_fidoPromptMux);
  return ok;
}

static void setFidoPromptAllowed(bool allowed) {
  portENTER_CRITICAL(&g_fidoPromptMux);
  g_fidoPromptAllowed.store(allowed);
  if (!allowed && g_fidoPromptState.active) {
    g_fidoPromptState.result = 1;
    g_fidoPromptState.active = false;
  }
  portEXIT_CRITICAL(&g_fidoPromptMux);
}

struct ScopedFidoBusy {
  ScopedFidoBusy() {
    g_fidoBusyExternal = true;
    setFidoPromptAllowed(false);
  }
  ~ScopedFidoBusy() {
    g_fidoBusyExternal = false;
  }
};

static bool isFidoPromptActive() {
  portENTER_CRITICAL(&g_fidoPromptMux);
  bool active = g_fidoPromptState.active;
  portEXIT_CRITICAL(&g_fidoPromptMux);
  return active;
}

static bool fidoSendPacketCb(const uint8_t pkt[skey::fido::CTAPHID_PACKET_SIZE], void*) {
  return skeyFidoUsbSendPacket(pkt, 100);
}

static uint32_t fidoRngCb(void*) {
  return esp_random();
}

static void fidoWinkCb(void*) {
  g_fidoWinkPending = true;
}

struct FidoRkMeta {
  uint8_t credId[32];
  bool    hmacSecret;
  char    rpId[65];
  char    userName[65];
  char    userDisplayName[65];
};

static skey::fido::MbedTlsFidoCrypto g_fidoCrypto(fillEspRandom);
static bool                           g_cryptoPostPassed = false;
static uint8_t                        g_cryptoPostCode   = 0;

class Esp32FidoStore : public skey::fido::IFidoStore {
public:
  static constexpr size_t MAX_RK_SLOTS   = 64;
  static constexpr size_t RK_V1_PT_LEN   = 357;
  static constexpr size_t RK_V1_FILE_LEN = 1 + 12 + RK_V1_PT_LEN + 16; // 386
  static constexpr size_t RK_V2_PT_LEN   = 32 + 32 + 32 + 64 + 1 + 1 + (skey::fido::FIDO_MAX_RP_ID_LEN + 1) + 65 + 65; // 548
  static constexpr size_t RK_V2_FILE_LEN = 1 + 12 + RK_V2_PT_LEN + 16; // 577

  bool getMasterSecret(uint8_t out[32]) override {
    ScopedFsLock lock;
    return getMasterSecretLocked(out);
  }

  bool nextSignCount(uint32_t& outCount) override {
    ScopedFsLock lock;
    Preferences prefs;
    if (!prefs.begin("skey_fido", false)) return false;
    uint32_t next = prefs.getUInt("signcnt", 0) + 1U;
    if (next == 0) next = 1;
    bool ok = (prefs.putUInt("signcnt", next) == sizeof(uint32_t));
    prefs.end();
    if (!ok) return false;
    outCount = next;
    return true;
  }

  skey::fido::BackupPolicy getBackupPolicy() const override {
    ScopedFsLock lock;
    return getBackupPolicyLocked();
  }

  bool setBackupPolicy(skey::fido::BackupPolicy p) {
    ScopedFidoBusy busyGuard;
    ScopedFidoOpLock opLock;
    bool ok = false;
    {
      ScopedFsLock lock;
      skey::fido::BackupPolicy curPol = skey::fido::BackupPolicy::HARDWARE_BOUND;
      {
        Preferences roPrefs;
        if (!roPrefs.begin("skey_fido", true)) return false;
        uint8_t v = roPrefs.getUChar("bkpol", 0);
        roPrefs.end();
        curPol = (v == 1) ? skey::fido::BackupPolicy::EXPORTABLE_SEED
                          : skey::fido::BackupPolicy::HARDWARE_BOUND;
      }
      if (curPol == p) {
        ok = true;
      } else if (residentKeyCountLocked() > 0) {
        ok = false; // 僅空憑證庫允許切換備份語意
      } else {
        // 即使 resetAllLocked() 部分失敗，仍須清除 RAM 內的 ECDH/pinToken/session 快取
        g_fidoClearAuthPending = true;
        if (resetAllLocked()) {
          // 切換策略必須輪換 msecret 並清 signcnt/PIN，防止匯出切換前既有的 HARDWARE_BOUND stateless 金鑰
          Preferences prefs;
          if (prefs.begin("skey_fido", false)) {
            ok = (prefs.putUChar("bkpol", static_cast<uint8_t>(p)) == 1U) ||
                 (prefs.putUChar("bkpol", static_cast<uint8_t>(p)) == 1U);
            prefs.end();
          }
        }
      }
    }
    return ok;
  }

  bool exportMasterSecretIfAllowed(uint8_t out[32]) {
    if (!out) return false;
    ScopedFsLock lock;
    if (getBackupPolicyLocked() != skey::fido::BackupPolicy::EXPORTABLE_SEED) {
      return false;
    }
    return getMasterSecretLocked(out);
  }

  bool hasPin() const override {
    ScopedFsLock lock;
    Preferences prefs;
    if (!prefs.begin("skey_fido", true)) return true; // fail-closed: 避免 NVS 暫時讀取失敗繞過 PIN 或覆寫 pinHash
    bool set = prefs.getBool("pinSet", false);
    prefs.end();
    return set;
  }

  bool getPinHashRecord(uint8_t outHash[32]) const override {
    if (!outHash) return false;
    ScopedFsLock lock;
    Preferences prefs;
    if (!prefs.begin("skey_fido", true)) return false;
    size_t n = prefs.getBool("pinSet", false) ? prefs.getBytes("pinHash", outHash, 32) : 0;
    prefs.end();
    return n == 32;
  }

  bool setPinHashRecord(const uint8_t hash[32], uint8_t retries) override {
    if (!hash) return false;
    ScopedFsLock lock;
    Preferences prefs;
    if (!prefs.begin("skey_fido", false)) return false;
    bool ok = (prefs.putBytes("pinHash", hash, 32) == 32) &&
              (prefs.putUChar("pinRet", retries) == 1U) &&
              (prefs.putBool("pinSet", true) == 1U);
    prefs.end();
    return ok;
  }

  uint8_t getPinRetries() const override {
    ScopedFsLock lock;
    Preferences prefs;
    if (!prefs.begin("skey_fido", true)) return 0;
    bool pinSet = prefs.getBool("pinSet", false);
    uint8_t r = prefs.isKey("pinRet")
                    ? prefs.getUChar("pinRet", 0)
                    : (pinSet ? 0 : skey::fido::PIN_MAX_RETRIES);
    prefs.end();
    return r;
  }

  bool setPinRetries(uint8_t retries) override {
    ScopedFsLock lock;
    Preferences prefs;
    if (!prefs.begin("skey_fido", false)) return false;
    bool ok = (prefs.putUChar("pinRet", retries) == 1U);
    prefs.end();
    return ok;
  }

  size_t residentKeyCount() const override {
    ScopedFsLock lock;
    return residentKeyCountLocked();
  }

  size_t maxResidentKeys() const override { return MAX_RK_SLOTS; }

  bool putResidentKey(const skey::fido::ResidentKeyRecord& rec) override {
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) return false;

    if (!LittleFS.exists("/fido")) LittleFS.mkdir("/fido");
    if (!LittleFS.exists("/fido/rk")) LittleFS.mkdir("/fido/rk");

    int targetSlot = -1;
    int firstFree = -1;
    skey::fido::ResidentKeyRecord existing;
    char path[24];

    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (!LittleFS.exists(path)) {
        if (firstFree < 0) firstFree = static_cast<int>(i);
        continue;
      }
      if (readSlotLocked(static_cast<uint8_t>(i), rkKey, existing)) {
        bool sameUser = (memcmp(existing.rpIdHash, rec.rpIdHash, 32) == 0) &&
                        (existing.userIdLen == rec.userIdLen) &&
                        (memcmp(existing.userId, rec.userId, rec.userIdLen) == 0);
        existing.wipeSecrets();
        if (sameUser) {
          targetSlot = static_cast<int>(i);
          break;
        }
      }
    }
    if (targetSlot < 0) targetSlot = firstFree;
    if (targetSlot < 0) {
      skey::secureZero(rkKey, sizeof(rkKey));
      return false;
    }

    bool ok = writeSlotLocked(static_cast<uint8_t>(targetSlot), rkKey, rec);
    if (ok) invalidateRkCacheLocked();
    skey::secureZero(rkKey, sizeof(rkKey));
    return ok;
  }

  bool findResidentKeyByCredId(const uint8_t rpIdHash[32],
                               const uint8_t* credId, size_t credIdLen,
                               skey::fido::ResidentKeyRecord& outRec) override {
    if (credIdLen != skey::fido::FIDO_RK_CRED_ID_LEN || !credId) return false;
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) return false;

    skey::fido::ResidentKeyRecord tmp;
    char path[24];
    bool found = false;
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (!LittleFS.exists(path)) continue;
      if (readSlotLocked(static_cast<uint8_t>(i), rkKey, tmp)) {
        if (memcmp(tmp.rpIdHash, rpIdHash, 32) == 0 &&
            memcmp(tmp.credId, credId, skey::fido::FIDO_RK_CRED_ID_LEN) == 0) {
          outRec = tmp;
          found = true;
          break;
        }
        tmp.wipeSecrets();
      }
    }
    tmp.wipeSecrets();
    skey::secureZero(rkKey, sizeof(rkKey));
    return found;
  }

  size_t findResidentKeysByRp(const uint8_t rpIdHash[32],
                              skey::fido::ResidentKeyRecord* outList,
                              size_t maxOut) override {
    if (!outList || maxOut == 0) return 0;
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) return 0;

    skey::fido::ResidentKeyRecord tmp;
    char path[24];
    size_t count = 0;
    for (size_t i = 0; i < MAX_RK_SLOTS && count < maxOut; ++i) {
      slotPath(i, path, sizeof(path));
      if (!LittleFS.exists(path)) continue;
      if (readSlotLocked(static_cast<uint8_t>(i), rkKey, tmp)) {
        if (memcmp(tmp.rpIdHash, rpIdHash, 32) == 0) {
          outList[count++] = tmp;
        }
        tmp.wipeSecrets();
      }
    }
    skey::secureZero(rkKey, sizeof(rkKey));
    return count;
  }

  bool getResidentKeyAtSlot(size_t slot, skey::fido::ResidentKeyRecord& outRec) override {
    if (slot >= MAX_RK_SLOTS) return false;
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) return false;
    bool ok = readSlotLocked(static_cast<uint8_t>(slot), rkKey, outRec);
    skey::secureZero(rkKey, sizeof(rkKey));
    return ok;
  }

  bool getResidentKeyByOrdinal(size_t ord, skey::fido::ResidentKeyRecord& outRec) {
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) return false;
    char path[24];
    size_t seen = 0;
    skey::fido::ResidentKeyRecord tmp;
    bool ok = false;
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (!LittleFS.exists(path)) continue;
      if (readSlotLocked(static_cast<uint8_t>(i), rkKey, tmp)) {
        if (seen == ord) {
          outRec = tmp;
          ok = true;
          break;
        }
        tmp.wipeSecrets();
        ++seen;
      }
    }
    tmp.wipeSecrets();
    skey::secureZero(rkKey, sizeof(rkKey));
    return ok;
  }

  bool deleteResidentKeyByCredId(const uint8_t* credId, size_t credIdLen) override {
    if (!credId || credIdLen != skey::fido::FIDO_RK_CRED_ID_LEN) return false;
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) return false;

    skey::fido::ResidentKeyRecord tmp;
    char path[24];
    bool deleted = false;
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (!LittleFS.exists(path)) continue;
      if (readSlotLocked(static_cast<uint8_t>(i), rkKey, tmp)) {
        bool match = (memcmp(tmp.credId, credId, skey::fido::FIDO_RK_CRED_ID_LEN) == 0);
        tmp.wipeSecrets();
        if (match) {
          deleted = LittleFS.remove(path);
          if (deleted) invalidateRkCacheLocked();
          break;
        }
      }
    }
    skey::secureZero(rkKey, sizeof(rkKey));
    return deleted;
  }

  bool updateResidentKeyUser(const uint8_t* credId, size_t credIdLen,
                             const uint8_t* userId, uint8_t userIdLen,
                             const char* userName, const char* userDisp) override {
    if (!credId || credIdLen != skey::fido::FIDO_RK_CRED_ID_LEN ||
        !userId || userIdLen == 0 || userIdLen > 64) return false;
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) return false;

    skey::fido::ResidentKeyRecord tmp;
    char path[24];
    bool updated = false;
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (!LittleFS.exists(path)) continue;
      if (readSlotLocked(static_cast<uint8_t>(i), rkKey, tmp)) {
        if (memcmp(tmp.credId, credId, skey::fido::FIDO_RK_CRED_ID_LEN) == 0) {
          if (tmp.userIdLen != userIdLen || memcmp(tmp.userId, userId, userIdLen) != 0) {
            tmp.wipeSecrets();
            break;
          }
          memset(tmp.userName, 0, sizeof(tmp.userName));
          if (userName) strncpy(tmp.userName, userName, sizeof(tmp.userName) - 1);
          memset(tmp.userDisplayName, 0, sizeof(tmp.userDisplayName));
          if (userDisp) strncpy(tmp.userDisplayName, userDisp, sizeof(tmp.userDisplayName) - 1);
          updated = writeSlotLocked(static_cast<uint8_t>(i), rkKey, tmp);
          if (updated) invalidateRkCacheLocked();
          tmp.wipeSecrets();
          break;
        }
        tmp.wipeSecrets();
      }
    }
    skey::secureZero(rkKey, sizeof(rkKey));
    return updated;
  }

  void listResidentKeyMeta(std::vector<FidoRkMeta>& outMeta) {
    ScopedFsLock lock;
    ensureRkMetaCacheLocked();
    outMeta = cachedRkMeta_;
  }

  void copyCachedResidentKeyMeta(std::vector<FidoRkMeta>& outMeta) {
    ScopedFsLock lock;
    ensureRkMetaCacheLocked();
    outMeta = cachedRkMeta_;
  }

  bool hasMatchingPasskey(const char* accLabel, const char* accUser) {
    if (!accLabel || accLabel[0] == '\0') return false;
    ScopedFsLock lock;
    ensureRkMetaCacheLocked();
    for (const auto& m : cachedRkMeta_) {
      if (skey::matchesPasskeyAccount(accLabel, accUser, m.rpId, m.userName, m.userDisplayName)) {
        return true;
      }
    }
    return false;
  }

  bool stageRestoreFidoBegin() {
    ScopedFsLock lock;
    if (!LittleFS.exists("/fido")) LittleFS.mkdir("/fido");
    if (!LittleFS.exists("/fido/rk_imp")) LittleFS.mkdir("/fido/rk_imp");
    clearImportDirLocked();
    return true;
  }

  bool stageRestoreRk(uint8_t slotIdx, const uint8_t seed[32],
                      const skey::fido::ResidentKeyRecord& rec) {
    if (slotIdx >= MAX_RK_SLOTS || !seed) return false;
    ScopedFsLock lock;
    uint8_t rkKey[32] = {0};
    static const uint8_t kInfo[] = "SKeyFIDO-RK-v1";
    if (!g_fidoCrypto.hkdfSha256(seed, 32, kInfo, sizeof(kInfo) - 1, rkKey, 32)) {
      return false;
    }
    if (!LittleFS.exists("/fido")) LittleFS.mkdir("/fido");
    if (!LittleFS.exists("/fido/rk_imp")) LittleFS.mkdir("/fido/rk_imp");
    char impPath[28];
    impSlotPath(slotIdx, impPath, sizeof(impPath));
    bool ok = writeSlotToPathLocked(impPath, "/fido/rk_imp/tmp.enc", slotIdx, rkKey, rec);
    skey::secureZero(rkKey, sizeof(rkKey));
    return ok;
  }

  bool ensureInitialized() {
    ScopedFsLock lock;
    uint8_t tmp[32] = {0};
    bool ok = getMasterSecretLocked(tmp);
    skey::secureZero(tmp, sizeof(tmp));
    return ok;
  }

  bool hasUsageState() const {
    ScopedFsLock lock;
    if (hasAnyRkFileLocked()) return true;
    Preferences prefs;
    if (!prefs.begin("skey_fido", true)) return true; // fail-closed
    bool used = prefs.isKey("pinSet") ||
                prefs.isKey("pinHash") ||
                prefs.isKey("pinRet") ||
                prefs.isKey("signcnt") ||
                prefs.isKey("bkpol") ||
                prefs.isKey("rgen");
    prefs.end();
    return used;
  }

  bool recoverInterruptedRestore() {
    ScopedFsLock lock;
    static constexpr const char* kPendingPath = "/fido/rk_bak/.pending";
    if (!LittleFS.exists(kPendingPath)) return true;

    uint8_t pendingHash[32] = {0};
    uint8_t phase = 0;
    uint32_t targetRgen = 0;
    bool hasPendingHash = false;
    bool hasTargetRgen = false;
    File pf = LittleFS.open(kPendingPath, "r");
    if (pf && pf.read(pendingHash, 32) == 32) {
      hasPendingHash = true;
      uint8_t p = 0;
      if (pf.read(&p, 1) == 1) phase = p;
      uint8_t rgenBuf[4] = {0};
      if (pf.read(rgenBuf, 4) == 4) {
        targetRgen = static_cast<uint32_t>(rgenBuf[0]) |
                     (static_cast<uint32_t>(rgenBuf[1]) << 8) |
                     (static_cast<uint32_t>(rgenBuf[2]) << 16) |
                     (static_cast<uint32_t>(rgenBuf[3]) << 24);
        hasTargetRgen = (targetRgen != 0U);
      }
    }
    if (pf) pf.close();

    if (hasPendingHash) {
      uint8_t curSeed[32] = {0};
      uint8_t curHash[32] = {0};
      uint32_t curRgen = 0;
      bool hasCurSeed = false;
      Preferences prefs;
      if (!prefs.begin("skey_fido", true)) {
        // NVS 讀取失敗時不可誤判為已提交或刪除 /fido/rk_bak，留待下次開機重試
        return false;
      }
      if (prefs.getBytes("msecret", curSeed, 32) == 32) {
        if (!g_fidoCrypto.sha256(curSeed, 32, curHash)) {
          skey::secureZero(curSeed, sizeof(curSeed));
          prefs.end();
          return false;
        }
        hasCurSeed = true;
      }
      if (!hasCurSeed && prefs.isKey("msecret")) {
        skey::secureZero(curSeed, sizeof(curSeed));
        prefs.end();
        return false;
      }
      curRgen = prefs.getUInt("rgen", 0U);
      prefs.end();
      skey::secureZero(curSeed, sizeof(curSeed));

      bool seedChanged = hasCurSeed && (memcmp(curHash, pendingHash, 32) != 0);
      bool nvsCommitted = seedChanged || (hasTargetRgen && curRgen == targetRgen);

      // 若 NVS 尚未提交（seed 未變且 rgen 未匹配），將舊 RK 復原回 /fido/rk
      if (!nvsCommitted) {
        if (!LittleFS.exists("/fido")) LittleFS.mkdir("/fido");
        if (!LittleFS.exists("/fido/rk")) LittleFS.mkdir("/fido/rk");
        bool restoreOk = true;
        char path[24], bakPath[28];
        if (phase == 1U) {
          // Phase 1：所有舊 RK 皆已移入 /fido/rk_bak，先清空可能寫入一半的新檔再還原
          for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
            slotPath(i, path, sizeof(path));
            if (LittleFS.exists(path) && !LittleFS.remove(path)) restoreOk = false;
          }
        }
        if (LittleFS.exists("/fido/rk/tmp.enc") && !LittleFS.remove("/fido/rk/tmp.enc")) {
          restoreOk = false;
        }
        if (!restoreOk) {
          // 清除 /fido/rk 失敗時禁止觸碰 /fido/rk_bak，保留 phase=1 留待下次重開機重試
          invalidateRkCacheLocked();
          return false;
        }
        if (phase == 1U) {
          // 先原子降回 phase 0 再將舊 RK 移出 /fido/rk_bak，避免回滾中途斷電或失敗後重開機誤刪已還原金鑰
          if (!writePendingMarkerLocked(pendingHash, 0U, hasTargetRgen ? targetRgen : 0U)) {
            invalidateRkCacheLocked();
            return false;
          }
          phase = 0U;
        }
        for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
          bakSlotPath(i, bakPath, sizeof(bakPath));
          slotPath(i, path, sizeof(path));
          if (LittleFS.exists(bakPath)) {
            if (LittleFS.exists(path) && !LittleFS.remove(path)) {
              restoreOk = false;
              continue;
            }
            if (!LittleFS.rename(bakPath, path)) restoreOk = false;
          }
        }
        if (!discardPendingVaultLocked()) restoreOk = false;
        if (!restoreOk) {
          // 任一檔案還原失敗時保留 /fido/rk_bak 與 .pending，留待下次開機重試
          invalidateRkCacheLocked();
          return false;
        }
      } else {
        // NVS msecret/rgen 已原子提交：冪等補齊剩餘 NVS 欄位（bkpol/signcnt/清舊 PIN）
        Preferences prefs;
        if (!prefs.begin("skey_fido", false)) {
          invalidateRkCacheLocked();
          return false;
        }
        bool ok = true;
        if (hasTargetRgen) ok = ok && (prefs.putUInt("rgen", targetRgen) == sizeof(uint32_t));
        ok = ok && (prefs.putUChar("bkpol", 1U) == 1U);
        ok = ok && (prefs.putUInt("signcnt", 0U) == sizeof(uint32_t));
        if (ok && prefs.isKey("pinSet"))  ok = prefs.remove("pinSet");
        if (ok && prefs.isKey("pinHash")) ok = prefs.remove("pinHash");
        if (ok && prefs.isKey("pinRet"))  ok = prefs.remove("pinRet");
        prefs.end();
        if (!ok || !applyPendingVaultLocked()) {
          invalidateRkCacheLocked();
          return false;
        }
      }
    } else {
      // .pending 毀損或長度不足：保守將 /fido/rk_bak 補回空的 /fido/rk slot，避免永久遺失舊 Passkeys
      if (!LittleFS.exists("/fido")) LittleFS.mkdir("/fido");
      if (!LittleFS.exists("/fido/rk")) LittleFS.mkdir("/fido/rk");
      bool restoreOk = true;
      char path[24], bakPath[28];
      for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
        bakSlotPath(i, bakPath, sizeof(bakPath));
        slotPath(i, path, sizeof(path));
        if (LittleFS.exists(bakPath) && !LittleFS.exists(path)) {
          if (!LittleFS.rename(bakPath, path)) restoreOk = false;
        }
      }
      if (!discardPendingVaultLocked()) restoreOk = false;
      if (!restoreOk) {
        invalidateRkCacheLocked();
        return false;
      }
    }
    bool cleaned = clearBackupDirLocked();
    clearImportDirLocked();
    invalidateRkCacheLocked();
    return cleaned;
  }

  bool commitRestoreFido(const uint8_t seed[32], size_t stagedCount, bool* outCommitted = nullptr) {
    if (outCommitted) *outCommitted = false;
    if (!seed || stagedCount > MAX_RK_SLOTS) return false;
    ScopedFidoBusy busyGuard;
    ScopedFidoOpLock opLock;
    ScopedFsLock lock;
    static constexpr const char* kPendingPath = "/fido/rk_bak/.pending";
    if (LittleFS.exists(kPendingPath)) {
      clearImportDirLocked();
      return false; // 尚有未完成的還原備份，禁止覆寫 /fido/rk_bak
    }
    if (!LittleFS.exists("/fido")) LittleFS.mkdir("/fido");
    if (!LittleFS.exists("/fido/rk")) LittleFS.mkdir("/fido/rk");
    if (!LittleFS.exists("/fido/rk_bak")) LittleFS.mkdir("/fido/rk_bak");

    char path[24], impPath[28], bakPath[28];
    // 先確認所有 staged 檔案皆存在，避免破壞現有資料
    for (size_t i = 0; i < stagedCount; ++i) {
      impSlotPath(i, impPath, sizeof(impPath));
      if (!LittleFS.exists(impPath)) {
        clearImportDirLocked();
        return false;
      }
    }

    // 確保 "skey_fido" namespace 與 msecret 存在，避免全新／已抹除裝置讀取失敗導致 pendingHash 全 0
    {
      uint8_t initSeed[32] = {0};
      bool ready = getMasterSecretLocked(initSeed);
      skey::secureZero(initSeed, sizeof(initSeed));
      if (!ready) {
        clearImportDirLocked();
        return false;
      }
    }

    // 備份目前 NVS 狀態（供失敗回滾）
    uint8_t oldSeed[32] = {0}, oldPinHash[32] = {0};
    bool oldHasSeed = false, oldHasBkPol = false, oldHasSignCnt = false, oldHasRgen = false;
    bool oldHasPinSet = false, oldPinSet = false, oldHasPinHash = false, oldPinHashKeyExists = false, oldHasPinRet = false;
    uint8_t oldBkPol = 0, oldPinRet = 0;
    uint32_t oldSignCnt = 0, oldRgen = 0;
    {
      Preferences prefs;
      if (!prefs.begin("skey_fido", true)) {
        clearImportDirLocked();
        return false;
      }
      oldHasSeed = (prefs.getBytes("msecret", oldSeed, 32) == 32);
      if (prefs.isKey("bkpol")) { oldBkPol = prefs.getUChar("bkpol", 0); oldHasBkPol = true; }
      if (prefs.isKey("signcnt")) { oldSignCnt = prefs.getUInt("signcnt", 0); oldHasSignCnt = true; }
      if (prefs.isKey("rgen")) { oldRgen = prefs.getUInt("rgen", 0); oldHasRgen = true; }
      if (prefs.isKey("pinSet")) { oldPinSet = prefs.getBool("pinSet", false); oldHasPinSet = true; }
      oldPinHashKeyExists = prefs.isKey("pinHash");
      oldHasPinHash = (prefs.getBytes("pinHash", oldPinHash, 32) == 32);
      if (prefs.isKey("pinRet")) { oldPinRet = prefs.getUChar("pinRet", 0); oldHasPinRet = true; }
      prefs.end();
    }
    uint32_t targetRgen = oldRgen + 1U;
    if (targetRgen == 0U) targetRgen = 1U;

    auto wipeOld = [&]() {
      skey::secureZero(oldSeed, sizeof(oldSeed));
      skey::secureZero(oldPinHash, sizeof(oldPinHash));
    };
    if (!oldHasSeed || (oldPinSet && oldPinHashKeyExists && !oldHasPinHash)) {
      wipeOld();
      clearImportDirLocked();
      return false;
    }

    if (!clearBackupDirLocked()) {
      wipeOld();
      clearImportDirLocked();
      return false;
    }
    uint8_t pendingHash[32] = {0};
    if (oldHasSeed) {
      if (!g_fidoCrypto.sha256(oldSeed, 32, pendingHash)) {
        wipeOld();
        clearImportDirLocked();
        return false;
      }
    }
    auto writePendingMarker = [&](uint8_t phaseByte) -> bool {
      return writePendingMarkerLocked(pendingHash, phaseByte, targetRgen);
    };
    if (!writePendingMarker(0U)) {
      if (LittleFS.exists(kPendingPath)) LittleFS.remove(kPendingPath);
      wipeOld();
      clearImportDirLocked();
      return false;
    }

    // 1. 將舊 /fido/rk/*.enc 移至 /fido/rk_bak/*.enc
    bool movedToBak[MAX_RK_SLOTS] = {false};
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      bakSlotPath(i, bakPath, sizeof(bakPath));
      if (!LittleFS.exists(path)) continue;
      if (!LittleFS.rename(path, bakPath)) {
        bool rbOk = true;
        for (size_t j = 0; j < i; ++j) {
          if (movedToBak[j]) {
            bakSlotPath(j, bakPath, sizeof(bakPath));
            slotPath(j, path, sizeof(path));
            if (!LittleFS.rename(bakPath, path)) rbOk = false;
          }
        }
        if (rbOk) {
          if (!clearBackupDirLocked()) {
            wipeOld();
            showFatalError("FIDO bak cleanup");
          }
          clearImportDirLocked();
          (void)discardPendingVaultLocked();
          wipeOld();
          invalidateRkCacheLocked();
          return false;
        }
        wipeOld();
        showFatalError("FIDO RK rollback");
      }
      movedToBak[i] = true;
    }
    if (LittleFS.exists("/fido/rk/tmp.enc")) LittleFS.remove("/fido/rk/tmp.enc");

    bool phase1Set = false;
    auto rollbackRk = [&](size_t newCount) -> bool {
      bool ok = true;
      for (size_t j = 0; j < newCount; ++j) {
        slotPath(j, path, sizeof(path));
        if (LittleFS.exists(path) && !LittleFS.remove(path)) ok = false;
      }
      if (!ok) return false;
      if (phase1Set) {
        // 先降回 phase 0 再將舊 RK 移出 /fido/rk_bak，避免回滾中途斷電被誤判為 phase 1 清空 /fido/rk
        if (!writePendingMarker(0U)) return false;
        phase1Set = false;
      }
      for (size_t j = 0; j < MAX_RK_SLOTS; ++j) {
        if (movedToBak[j]) {
          bakSlotPath(j, bakPath, sizeof(bakPath));
          slotPath(j, path, sizeof(path));
          if (LittleFS.exists(path) && !LittleFS.remove(path)) {
            ok = false;
            continue;
          }
          if (!LittleFS.rename(bakPath, path)) ok = false;
        }
      }
      return ok;
    };

    // 標記所有舊 RK 已備份完成（Phase 1）
    if (!writePendingMarker(1U)) {
      if (rollbackRk(0)) {
        if (!clearBackupDirLocked()) {
          wipeOld();
          showFatalError("FIDO bak cleanup");
        }
        clearImportDirLocked();
        (void)discardPendingVaultLocked();
        wipeOld();
        invalidateRkCacheLocked();
        return false;
      }
      wipeOld();
      showFatalError("FIDO RK rollback");
    }
    phase1Set = true;

    // 2. 將新 staged /fido/rk_imp/*.enc 移至 /fido/rk/*.enc
    size_t movedNew = 0;
    for (size_t i = 0; i < stagedCount; ++i) {
      impSlotPath(i, impPath, sizeof(impPath));
      slotPath(i, path, sizeof(path));
      if (!LittleFS.rename(impPath, path)) {
        if (rollbackRk(movedNew)) {
          if (!clearBackupDirLocked()) {
            wipeOld();
            showFatalError("FIDO bak cleanup");
          }
          clearImportDirLocked();
          (void)discardPendingVaultLocked();
          wipeOld();
          invalidateRkCacheLocked();
          return false;
        }
        wipeOld();
        showFatalError("FIDO RK rollback");
      }
      ++movedNew;
    }

    // 3. 所有新 RK 就定位後才原子覆寫 msecret 與 rgen（絕不先 prefs.clear()，避免斷電遺失舊 seed）
    Preferences prefs;
    bool prefOk = prefs.begin("skey_fido", false);
    bool seedWritten = false;
    bool rgenWritten = false;
    bool metaRestored = true;
    bool rgenRestored = true;
    bool seedRestored = true;
    if (prefOk) {
      seedWritten = (prefs.putBytes("msecret", seed, 32) == 32);
      if (seedWritten) {
        rgenWritten = (prefs.putUInt("rgen", targetRgen) == sizeof(uint32_t));
      }
      prefOk = seedWritten && rgenWritten;
      if (prefOk) {
        prefOk = (prefs.putUChar("bkpol", 1U) == 1U) &&
                 (prefs.putUInt("signcnt", 0U) == sizeof(uint32_t));
        if (prefOk && prefs.isKey("pinSet"))  prefOk = prefs.remove("pinSet");
        if (prefOk && prefs.isKey("pinHash")) prefOk = prefs.remove("pinHash");
        if (prefOk && prefs.isKey("pinRet"))  prefOk = prefs.remove("pinRet");
      }
      if (!prefOk) {
        // 先回滾 metadata (bkpol/signcnt/PIN)，全部成功才回滾 rgen 與 msecret，防止舊 HARDWARE_BOUND seed 被降級
        if (seedWritten && rgenWritten) {
          if (oldHasBkPol) { if (prefs.putUChar("bkpol", oldBkPol) != 1U) metaRestored = false; }
          else if (prefs.isKey("bkpol") && !prefs.remove("bkpol")) metaRestored = false;
          if (oldHasSignCnt) { if (prefs.putUInt("signcnt", oldSignCnt) != sizeof(uint32_t)) metaRestored = false; }
          else if (prefs.isKey("signcnt") && !prefs.remove("signcnt")) metaRestored = false;
          if (oldHasPinSet) { if (prefs.putBool("pinSet", oldPinSet) != 1U) metaRestored = false; }
          else if (prefs.isKey("pinSet") && !prefs.remove("pinSet")) metaRestored = false;
          if (oldHasPinHash) { if (prefs.putBytes("pinHash", oldPinHash, 32) != 32) metaRestored = false; }
          else if (prefs.isKey("pinHash") && !prefs.remove("pinHash")) metaRestored = false;
          if (oldHasPinRet) { if (prefs.putUChar("pinRet", oldPinRet) != 1U) metaRestored = false; }
          else if (prefs.isKey("pinRet") && !prefs.remove("pinRet")) metaRestored = false;
        }
        if (metaRestored && rgenWritten) {
          rgenRestored = oldHasRgen
                             ? (prefs.putUInt("rgen", oldRgen) == sizeof(uint32_t))
                             : (!prefs.isKey("rgen") || prefs.remove("rgen"));
        }
        if (metaRestored && rgenRestored && seedWritten) {
          seedRestored = oldHasSeed
                             ? (prefs.putBytes("msecret", oldSeed, 32) == 32)
                             : (!prefs.isKey("msecret") || prefs.remove("msecret"));
        }
      }
      prefs.end();
    }
    if (!prefOk) {
      if (metaRestored && rgenRestored && seedRestored) {
        if (rollbackRk(movedNew)) {
          if (!clearBackupDirLocked()) {
            wipeOld();
            showFatalError("FIDO bak cleanup");
          }
          clearImportDirLocked();
          (void)discardPendingVaultLocked();
        } else {
          wipeOld();
          showFatalError("FIDO RK rollback");
        }
      } else if (!metaRestored || !rgenRestored) {
        // 保留 msecret=newSeed、rgen=targetRgen、新 RK 與 .pending，停機待下次開機一致向前完成修復
        wipeOld();
        showFatalError("FIDO NVS pending");
      } else {
        // metadata 與 rgen 已回滾但 msecret 回滾失敗：停機防不一致狀態
        wipeOld();
        showFatalError("FIDO NVS rollback");
      }
      wipeOld();
      invalidateRkCacheLocked();
      return false;
    }

    // 4. 先套用 /vault.restore，再清 /fido/rk_bak 舊檔並最後移除 .pending（確保若斷電仍可由 roll-forward 完成修復）
    if (outCommitted) *outCommitted = true;
    g_fidoClearAuthPending = true;
    bool vaultOk = applyPendingVaultLocked();
    bool bakCleared = vaultOk ? clearBackupDirLocked() : false;
    clearImportDirLocked();
    wipeOld();
    invalidateRkCacheLocked();
    return vaultOk && bakCleared;
  }

  void abortRestoreFido() {
    ScopedFsLock lock;
    clearImportDirLocked();
    (void)discardPendingVaultLocked();
  }

  bool resetAll() override {
    ScopedFsLock lock;
    return resetAllLocked();
  }

private:
  static constexpr const char* kVaultRestorePath = "/vault.restore";

  static bool writePendingMarkerLocked(const uint8_t pendingHash[32], uint8_t phaseByte, uint32_t targetRgen) {
    static constexpr const char* kPendingPath = "/fido/rk_bak/.pending";
    static constexpr const char* kPendingTmpPath = "/fido/rk_bak/.pending.tmp";
    if (!LittleFS.exists("/fido")) LittleFS.mkdir("/fido");
    if (!LittleFS.exists("/fido/rk_bak")) LittleFS.mkdir("/fido/rk_bak");
    uint8_t rgenBuf[4] = {
      static_cast<uint8_t>(targetRgen & 0xFFU),
      static_cast<uint8_t>((targetRgen >> 8) & 0xFFU),
      static_cast<uint8_t>((targetRgen >> 16) & 0xFFU),
      static_cast<uint8_t>((targetRgen >> 24) & 0xFFU)
    };
    File pf = LittleFS.open(kPendingTmpPath, "w");
    bool ok = pf && (pf.write(pendingHash, 32) == 32) &&
              (pf.write(&phaseByte, 1) == 1) &&
              (pf.write(rgenBuf, 4) == 4);
    if (pf) {
      pf.flush();
      pf.close();
    }
    if (!ok || !LittleFS.rename(kPendingTmpPath, kPendingPath)) {
      if (LittleFS.exists(kPendingTmpPath)) LittleFS.remove(kPendingTmpPath);
      return false;
    }
    return true;
  }

  static bool applyPendingVaultLocked() {
    if (!LittleFS.exists(kVaultRestorePath)) return true;
    if (LittleFS.exists("/vault.json") && !LittleFS.remove("/vault.json")) return false;
    return LittleFS.rename(kVaultRestorePath, "/vault.json");
  }

  static bool discardPendingVaultLocked() {
    return !LittleFS.exists(kVaultRestorePath) || LittleFS.remove(kVaultRestorePath);
  }

  bool resetAllLocked() {
    Preferences prefs;
    if (!prefs.begin("skey_fido", false)) return false;
    bool fsOk = true;
    char path[24];
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (LittleFS.exists(path) && !LittleFS.remove(path)) fsOk = false;
    }
    if (LittleFS.exists("/fido/rk/tmp.enc") && !LittleFS.remove("/fido/rk/tmp.enc")) {
      fsOk = false;
    }
    clearImportDirLocked();
    if (!discardPendingVaultLocked()) fsOk = false;
    if (!clearBackupDirLocked()) fsOk = false;
    invalidateRkCacheLocked();
    if (!fsOk) {
      // 若殘留舊 RK 或 .pending 未清除，禁止輪換 msecret（避免重開機誤觸發 roll-forward）
      prefs.end();
      return false;
    }
    bool cleared = prefs.clear();
    if (cleared) {
      uint8_t fresh[32] = {0};
      esp_fill_random(fresh, sizeof(fresh));
      cleared = (prefs.putBytes("msecret", fresh, sizeof(fresh)) == sizeof(fresh));
      skey::secureZero(fresh, sizeof(fresh));
    }
    prefs.end();
    return cleared;
  }
  static void slotPath(size_t slot, char* buf, size_t bufLen) {
    snprintf(buf, bufLen, "/fido/rk/%02u.enc", static_cast<unsigned>(slot));
  }

  static void impSlotPath(size_t slot, char* buf, size_t bufLen) {
    snprintf(buf, bufLen, "/fido/rk_imp/%02u.enc", static_cast<unsigned>(slot));
  }

  static void bakSlotPath(size_t slot, char* buf, size_t bufLen) {
    snprintf(buf, bufLen, "/fido/rk_bak/%02u.enc", static_cast<unsigned>(slot));
  }

  void clearImportDirLocked() {
    char impPath[28];
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      impSlotPath(i, impPath, sizeof(impPath));
      if (LittleFS.exists(impPath)) LittleFS.remove(impPath);
    }
    if (LittleFS.exists("/fido/rk_imp/tmp.enc")) LittleFS.remove("/fido/rk_imp/tmp.enc");
  }

  bool clearBackupDirLocked() {
    bool ok = true;
    char bakPath[28];
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      bakSlotPath(i, bakPath, sizeof(bakPath));
      if (LittleFS.exists(bakPath) && !LittleFS.remove(bakPath)) ok = false;
    }
    if (LittleFS.exists("/fido/rk_bak/.pending.tmp") && !LittleFS.remove("/fido/rk_bak/.pending.tmp")) {
      ok = false;
    }
    // 僅在所有備份檔都已清除後才移除 .pending 標記，避免孤立的舊 RK 殘留於 flash
    if (ok && LittleFS.exists("/fido/rk_bak/.pending") && !LittleFS.remove("/fido/rk_bak/.pending")) {
      ok = false;
    }
    return ok;
  }

  bool hasAnyRkFileLocked() const {
    char path[24];
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (LittleFS.exists(path)) return true;
    }
    return false;
  }

  bool getMasterSecretLocked(uint8_t out[32]) {
    if (!out) return false;
    Preferences prefs;
    if (!prefs.begin("skey_fido", false)) return false;
    size_t n = prefs.getBytes("msecret", out, 32);
    if (n != 32) {
      // 若 msecret 或任一 FIDO 使用狀態已存在但讀取異常，禁止覆寫輪換以免永久遺失既有憑證
      if (prefs.isKey("msecret") || prefs.isKey("pinSet") || prefs.isKey("pinHash") ||
          prefs.isKey("pinRet") || prefs.isKey("signcnt") || prefs.isKey("bkpol") ||
          prefs.isKey("rgen") || hasAnyRkFileLocked()) {
        skey::secureZero(out, 32);
        prefs.end();
        return false;
      }
      esp_fill_random(out, 32);
      if (prefs.putBytes("msecret", out, 32) != 32) {
        skey::secureZero(out, 32);
        prefs.end();
        return false;
      }
    }
    prefs.end();
    return true;
  }

  skey::fido::BackupPolicy getBackupPolicyLocked() const {
    Preferences prefs;
    if (!prefs.begin("skey_fido", true)) return skey::fido::BackupPolicy::HARDWARE_BOUND;
    uint8_t v = prefs.getUChar("bkpol", 0);
    prefs.end();
    return (v == 1) ? skey::fido::BackupPolicy::EXPORTABLE_SEED
                    : skey::fido::BackupPolicy::HARDWARE_BOUND;
  }

  mutable int8_t cachedRkCount_ = -1;
  mutable bool cachedRkMetaValid_ = false;
  mutable std::vector<FidoRkMeta> cachedRkMeta_;

  void invalidateRkCacheLocked() {
    cachedRkCount_ = -1;
    cachedRkMetaValid_ = false;
    cachedRkMeta_.clear();
    oledDirty = true;
  }

  void ensureRkMetaCacheLocked() {
    if (cachedRkMetaValid_) return;
    cachedRkMeta_.clear();
    uint8_t rkKey[32] = {0};
    if (!deriveRkKeyLocked(rkKey)) {
      // NVS 暫時讀取失敗不可寫死 cachedRkCount_ = 0，避免誤放行切換 BackupPolicy 清空憑證庫
      return;
    }
    skey::fido::ResidentKeyRecord tmp;
    size_t existingFiles = 0;
    char path[24];
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (!LittleFS.exists(path)) continue;
      ++existingFiles;
      if (readSlotLocked(static_cast<uint8_t>(i), rkKey, tmp)) {
        FidoRkMeta m = {};
        memcpy(m.credId, tmp.credId, 32);
        m.hmacSecret = tmp.hmacSecret;
        size_t tmpRpLen = strlen(tmp.rpId);
        if (tmpRpLen >= sizeof(m.rpId)) {
          snprintf(m.rpId, sizeof(m.rpId), "..%s",
                   tmp.rpId + (tmpRpLen - (sizeof(m.rpId) - 3)));
        } else {
          memcpy(m.rpId, tmp.rpId, tmpRpLen);
          m.rpId[tmpRpLen] = '\0';
        }
        strncpy(m.userName, tmp.userName, sizeof(m.userName) - 1);
        strncpy(m.userDisplayName, tmp.userDisplayName, sizeof(m.userDisplayName) - 1);
        cachedRkMeta_.push_back(m);
        tmp.wipeSecrets();
      }
    }
    skey::secureZero(rkKey, sizeof(rkKey));
    cachedRkCount_ = static_cast<int8_t>(existingFiles);
    cachedRkMetaValid_ = true;
  }

  size_t residentKeyCountLocked() const {
    if (cachedRkCount_ >= 0) return static_cast<size_t>(cachedRkCount_);
    size_t cnt = 0;
    char path[24];
    for (size_t i = 0; i < MAX_RK_SLOTS; ++i) {
      slotPath(i, path, sizeof(path));
      if (LittleFS.exists(path)) ++cnt;
    }
    cachedRkCount_ = static_cast<int8_t>(cnt);
    return cnt;
  }

  bool deriveRkKeyLocked(uint8_t outKey[32]) {
    uint8_t master[32] = {0};
    bool ok = getMasterSecretLocked(master);
    if (ok) {
      static const uint8_t kInfo[] = "SKeyFIDO-RK-v1";
      ok = g_fidoCrypto.hkdfSha256(master, sizeof(master), kInfo, sizeof(kInfo) - 1, outKey, 32);
    }
    skey::secureZero(master, sizeof(master));
    return ok;
  }

  bool writeSlotToPathLocked(const char* finalPath, const char* tmpPath,
                             uint8_t slot, const uint8_t rkKey[32],
                             const skey::fido::ResidentKeyRecord& rec) {
    uint8_t pt[RK_V2_PT_LEN] = {0};
    size_t off = 0;
    memcpy(pt + off, rec.rpIdHash, 32); off += 32;
    memcpy(pt + off, rec.credId, 32);   off += 32;
    memcpy(pt + off, rec.privKey, 32);  off += 32;
    memcpy(pt + off, rec.userId, 64);   off += 64;
    pt[off++] = rec.userIdLen;
    pt[off++] = static_cast<uint8_t>((rec.credProtect & 0x07U) | (rec.hmacSecret ? 0x80U : 0x00U));
    memcpy(pt + off, rec.rpId, sizeof(rec.rpId)); off += sizeof(rec.rpId);
    memcpy(pt + off, rec.userName, 65);           off += 65;
    memcpy(pt + off, rec.userDisplayName, 65);    off += 65;

    uint8_t fileBuf[RK_V2_FILE_LEN] = {0};
    fileBuf[0] = 0x02;
    esp_fill_random(fileBuf + 1, 12);
    uint8_t aad[4] = {'R', 'K', slot, 0x02};

    bool ok = g_fidoCrypto.aes256GcmEncrypt(
        rkKey, fileBuf + 1, aad, sizeof(aad),
        pt, RK_V2_PT_LEN, fileBuf + 13, fileBuf + 13 + RK_V2_PT_LEN);
    skey::secureZero(pt, sizeof(pt));
    if (!ok) return false;

    if (LittleFS.exists(tmpPath)) LittleFS.remove(tmpPath);
    File f = LittleFS.open(tmpPath, "w");
    if (!f) {
      skey::secureZero(fileBuf, sizeof(fileBuf));
      return false;
    }
    size_t written = f.write(fileBuf, sizeof(fileBuf));
    f.flush();
    f.close();
    skey::secureZero(fileBuf, sizeof(fileBuf));
    if (written != sizeof(fileBuf)) {
      LittleFS.remove(tmpPath);
      return false;
    }
    if (!LittleFS.rename(tmpPath, finalPath)) {
      LittleFS.remove(tmpPath);
      return false;
    }
    return true;
  }

  bool writeSlotLocked(uint8_t slot, const uint8_t rkKey[32],
                       const skey::fido::ResidentKeyRecord& rec) {
    char finalPath[24];
    slotPath(slot, finalPath, sizeof(finalPath));
    return writeSlotToPathLocked(finalPath, "/fido/rk/tmp.enc", slot, rkKey, rec);
  }

  bool readSlotLocked(uint8_t slot, const uint8_t rkKey[32],
                      skey::fido::ResidentKeyRecord& outRec) {
    char path[24];
    slotPath(slot, path, sizeof(path));
    File f = LittleFS.open(path, "r");
    size_t sz = f ? static_cast<size_t>(f.size()) : 0;
    if (!f || (sz != RK_V2_FILE_LEN && sz != RK_V1_FILE_LEN)) {
      if (f) f.close();
      return false;
    }
    uint8_t fileBuf[RK_V2_FILE_LEN] = {0};
    size_t rd = f.read(fileBuf, sz);
    f.close();
    bool isV2 = (sz == RK_V2_FILE_LEN && fileBuf[0] == 0x02);
    bool isV1 = (sz == RK_V1_FILE_LEN && fileBuf[0] == 0x01);
    if (rd != sz || (!isV2 && !isV1)) {
      skey::secureZero(fileBuf, sizeof(fileBuf));
      return false;
    }

    uint8_t aadV2[4] = {'R', 'K', slot, 0x02};
    uint8_t aadV1[3] = {'R', 'K', slot};
    uint8_t pt[RK_V2_PT_LEN] = {0};
    size_t ptLen = isV2 ? RK_V2_PT_LEN : RK_V1_PT_LEN;
    bool ok = g_fidoCrypto.aes256GcmDecrypt(
        rkKey, fileBuf + 1,
        isV2 ? aadV2 : aadV1, isV2 ? sizeof(aadV2) : sizeof(aadV1),
        fileBuf + 13, ptLen, fileBuf + 13 + ptLen, pt);
    skey::secureZero(fileBuf, sizeof(fileBuf));
    if (!ok) {
      skey::secureZero(pt, sizeof(pt));
      return false;
    }

    size_t off = 0;
    memcpy(outRec.rpIdHash, pt + off, 32); off += 32;
    memcpy(outRec.credId, pt + off, 32);   off += 32;
    memcpy(outRec.privKey, pt + off, 32);  off += 32;
    memcpy(outRec.userId, pt + off, 64);   off += 64;
    outRec.userIdLen   = pt[off++];
    uint8_t cpByte     = pt[off++];
    outRec.credProtect = cpByte & 0x07U;
    if (outRec.credProtect < 1 || outRec.credProtect > 3) outRec.credProtect = 1;
    outRec.hmacSecret  = (cpByte & 0x80U) != 0;
    memset(outRec.rpId, 0, sizeof(outRec.rpId));
    if (isV2) {
      memcpy(outRec.rpId, pt + off, sizeof(outRec.rpId));
      off += sizeof(outRec.rpId);
      outRec.rpId[sizeof(outRec.rpId) - 1] = '\0';
    } else {
      memcpy(outRec.rpId, pt + off, 65);
      off += 65;
      outRec.rpId[64] = '\0';
    }
    memcpy(outRec.userName, pt + off, 65);        off += 65;
    memcpy(outRec.userDisplayName, pt + off, 65); off += 65;
    outRec.userName[64] = '\0';
    outRec.userDisplayName[64] = '\0';
    skey::secureZero(pt, sizeof(pt));
    if (outRec.userIdLen > 64) {
      outRec.wipeSecrets();
      return false;
    }
    return true;
  }
};

class Esp32FidoPrompt : public skey::fido::IFidoUserPrompt {
public:
  skey::fido::UpResult requestUserPresence(uint32_t cid, skey::fido::UpOp op,
                                           const char* rpId, const char* userName,
                                           uint32_t timeoutMs) override {
    uint32_t startMs = static_cast<uint32_t>(millis());
    uint32_t mySeq = 0;
    portENTER_CRITICAL(&g_fidoPromptMux);
    if (!g_fidoPromptAllowed.load() || g_webUsbPromptActive.load() ||
        g_fidoBusyExternal.load() || webUsbRestoreFido.load() ||
        !cfg.isInitialized || pinLocked || rcWipePending || webServerRunning ||
        isLockActive(pinLockUntil, startMs)) {
      portEXIT_CRITICAL(&g_fidoPromptMux);
      return skey::fido::UpResult::DENIED;
    }
    mySeq = ++g_fidoPromptState.seq;
    if (mySeq == 0) mySeq = ++g_fidoPromptState.seq;
    const char* rpSafe = rpId ? rpId : "";
    size_t rpSafeLen = strlen(rpSafe);
    if (rpSafeLen >= sizeof(g_fidoPromptState.rpId)) {
      snprintf(g_fidoPromptState.rpId, sizeof(g_fidoPromptState.rpId), "..%s",
               rpSafe + (rpSafeLen - (sizeof(g_fidoPromptState.rpId) - 3)));
    } else {
      memcpy(g_fidoPromptState.rpId, rpSafe, rpSafeLen);
      g_fidoPromptState.rpId[rpSafeLen] = '\0';
    }
    strncpy(g_fidoPromptState.userName, userName ? userName : "",
            sizeof(g_fidoPromptState.userName) - 1);
    g_fidoPromptState.userName[sizeof(g_fidoPromptState.userName) - 1] = '\0';
    g_fidoPromptState.op = static_cast<uint8_t>(op);
    g_fidoPromptState.deadlineMs = startMs + timeoutMs;
    g_fidoPromptState.result = -1;
    g_fidoPromptState.active = true;
    portEXIT_CRITICAL(&g_fidoPromptMux);

    uint32_t lastKeepaliveMs = startMs;
    g_ctapHid.sendKeepalive(cid, skey::fido::KEEPALIVE_UPNEEDED);

    uint8_t pkt[skey::fido::CTAPHID_PACKET_SIZE] = {0};
    while (true) {
      int8_t res = -1;
      portENTER_CRITICAL(&g_fidoPromptMux);
      if (g_fidoPromptState.seq == mySeq) {
        res = g_fidoPromptState.result;
        if (res >= 0) {
          g_fidoPromptState.active = false;
          g_fidoPromptState.result = -1;
        }
      } else {
        res = 1;
      }
      portEXIT_CRITICAL(&g_fidoPromptMux);
      if (res >= 0) {
        return (res == 0) ? skey::fido::UpResult::APPROVED
                          : skey::fido::UpResult::DENIED;
      }

      uint32_t nowMs = static_cast<uint32_t>(millis());
      if (static_cast<uint32_t>(nowMs - startMs) >= timeoutMs) {
        portENTER_CRITICAL(&g_fidoPromptMux);
        if (g_fidoPromptState.seq == mySeq) {
          g_fidoPromptState.active = false;
          g_fidoPromptState.result = -1;
        }
        portEXIT_CRITICAL(&g_fidoPromptMux);
        return skey::fido::UpResult::TIMEOUT;
      }

      if (skeyFidoUsbReceivePacket(pkt, 50)) {
        uint32_t pktCid = (static_cast<uint32_t>(pkt[0]) << 24) |
                          (static_cast<uint32_t>(pkt[1]) << 16) |
                          (static_cast<uint32_t>(pkt[2]) << 8)  |
                          static_cast<uint32_t>(pkt[3]);
        bool isCancel = ((pkt[4] & 0x80U) != 0) &&
                        ((pkt[4] & 0x7FU) == skey::fido::CMD_CANCEL);
        skey::secureZero(pkt, sizeof(pkt));
        if (pktCid == cid && isCancel) {
          portENTER_CRITICAL(&g_fidoPromptMux);
          if (g_fidoPromptState.seq == mySeq) {
            g_fidoPromptState.active = false;
            g_fidoPromptState.result = -1;
          }
          portEXIT_CRITICAL(&g_fidoPromptMux);
          return skey::fido::UpResult::CANCELLED;
        }
        if (pktCid != cid && pktCid != 0) {
          g_ctapHid.sendError(pktCid, skey::fido::ERR_CHANNEL_BUSY);
        }
      }

      nowMs = static_cast<uint32_t>(millis());
      if (static_cast<uint32_t>(nowMs - lastKeepaliveMs) >= 100UL) {
        g_ctapHid.sendKeepalive(cid, skey::fido::KEEPALIVE_UPNEEDED);
        lastKeepaliveMs = nowMs;
      }
    }
  }
};

static Esp32FidoStore          g_fidoStore;
static Esp32FidoPrompt         g_fidoPrompt;
static skey::fido::Ctap2Engine g_ctap2(g_fidoCrypto, g_fidoStore, g_fidoPrompt);

static bool fidoCborCb(uint32_t cid, const uint8_t* req, size_t reqLen,
                       uint8_t* resp, size_t maxResp, size_t& outRespLen, void*) {
  ScopedFidoOpLock opLock;
  if (g_fidoClearAuthPending) {
    g_fidoClearAuthPending = false;
    g_fidoClearCachesPending = false;
    g_ctap2.clearAuthAndSessionCaches();
  } else if (g_fidoClearCachesPending) {
    g_fidoClearCachesPending = false;
    g_ctap2.clearSessionCaches();
  }
  if (webServerRunning || g_fidoBusyExternal || g_webUsbPromptActive || webUsbRestoreFido) {
    return false;
  }
  uint32_t nowMs = static_cast<uint32_t>(millis());
  g_ctap2.setLocked(!cfg.isInitialized || pinLocked || rcWipePending ||
                    isLockActive(pinLockUntil, nowMs));
  return g_ctap2.handleCbor(cid, req, reqLen, resp, maxResp, outRespLen, nowMs);
}

static void fidoTaskMain(void*) {
  skey::fido::CtapHidCallbacks cb;
  cb.sendPacket = fidoSendPacketCb;
  cb.rng32      = fidoRngCb;
  cb.onWink     = fidoWinkCb;
  cb.onCancel   = nullptr;
  cb.onCbor     = fidoCborCb;
  cb.ctx        = nullptr;
  g_ctapHid.setCallbacks(cb);

  uint8_t pkt[skey::fido::CTAPHID_PACKET_SIZE] = {0};
  while (true) {
    bool got = skeyFidoUsbReceivePacket(pkt, 50);
    if (g_fidoClearAuthPending) {
      g_fidoClearAuthPending = false;
      g_fidoClearCachesPending = false;
      g_ctap2.clearAuthAndSessionCaches();
    } else if (g_fidoClearCachesPending) {
      g_fidoClearCachesPending = false;
      g_ctap2.clearSessionCaches();
    }
    g_ctapHid.setBusy(webServerRunning || g_fidoBusyExternal || g_webUsbPromptActive ||
                      webUsbRestoreFido || g_fidoClearAuthPending);
    uint32_t nowMs = (uint32_t)millis();
    g_ctap2.tick(nowMs);
    if (got) {
      g_ctapHid.onPacket(pkt, nowMs);
      skey::secureZero(pkt, sizeof(pkt));
    }
    g_ctapHid.tick(nowMs);
  }
}

// ============================================================
// 8. 按鍵讀取
// ============================================================
ButtonEvt getButton() {
  bool k1 = (digitalRead(PIN_K1) == LOW);
  bool k2 = (digitalRead(PIN_K2) == LOW);
  bool k3 = (digitalRead(PIN_K3) == LOW);
  bool k4 = (digitalRead(PIN_K4) == LOW);
  if (!k1 && !k2 && !k3 && !k4) return {KEY_VAL_NONE};

  delay(COMBO_DETECT_MS);
  bool a1 = (digitalRead(PIN_K1) == LOW);
  bool a2 = (digitalRead(PIN_K2) == LOW);
  bool a3 = (digitalRead(PIN_K3) == LOW);
  bool a4 = (digitalRead(PIN_K4) == LOW);
  delay(15);
  k1 = a1 && (digitalRead(PIN_K1) == LOW);
  k2 = a2 && (digitalRead(PIN_K2) == LOW);
  k3 = a3 && (digitalRead(PIN_K3) == LOW);
  k4 = a4 && (digitalRead(PIN_K4) == LOW);
  if (!k1 && !k2 && !k3 && !k4) return {KEY_VAL_NONE};

  if (k1 && k2) {
    while (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW) delay(10);
    delay(20); feedback(60, 0x00FFFF);
    return {KEY_VAL_COMBO};
  }

  // 防範 K3/K4 短按時的暫態電氣串擾：兩者同時為 LOW 時再複檢 15ms，仍並存則優先視為 K4
  if (k3 && k4) {
    delay(15);
    bool r3 = (digitalRead(PIN_K3) == LOW);
    bool r4 = (digitalRead(PIN_K4) == LOW);
    if (r4) { k3 = false; k4 = true; }
    else if (r3) { k3 = true; k4 = false; }
  }

  const int pins[4] = {PIN_K1, PIN_K2, PIN_K3, PIN_K4};
  bool states[4] = {k1, k2, k3, k4};
  for (int i = 0; i < 4; i++) {
    if (!states[i]) continue;
    unsigned long start = millis(); bool lng = false;
    while (digitalRead(pins[i]) == LOW) {
      if (!lng && (millis() - start) > LONG_PRESS_MS) {
        feedback(40, 0x222222); lng = true;
      }
      delay(10);
    }
    delay(20);
    if (i == 3) return {lng ? (uint8_t)KEY_VAL_BACK : (uint8_t)KEY_VAL_DEL};
    static const char shortMap[3] = {'1','2','3'};
    static const char longMap[3]  = {'A','B','C'};
    return {(uint8_t)(lng ? longMap[i] : shortMap[i])};
  }
  return {KEY_VAL_NONE};
}

// ============================================================
// 9. PIN 工具
// ============================================================
void clearPinBuf() {
  skey::secureZero(pinBuf, sizeof(pinBuf));
  pinBufIdx       = 0;
  pinInputStart   = millis();
  pinLastCharTime = 0;
}

inline void pinBufAddChar(char c) {
  if (pinBufIdx < PIN_LEN) {
    pinBuf[pinBufIdx++] = c;
    pinBuf[pinBufIdx]   = '\0';
    pinLastCharTime     = nonZeroMs(millis());
    pinInputStart       = pinLastCharTime;
  }
}

inline void pinBufDelChar() {
  if (pinBufIdx > 0) {
    pinBuf[--pinBufIdx] = '\0';
    pinLastCharTime     = 0;
    pinInputStart       = millis();
    feedback(20, 0);
  }
}

bool isPinChar(uint8_t v) {
  return (v=='1'||v=='2'||v=='3'||v=='A'||v=='B'||v=='C');
}

// ============================================================
// 10. 繪圖工具
// ============================================================
void drawClockBar(uint32_t utcEpoch) {
  if (utcEpoch == 0) {
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(1, 7, "RTC READ ERROR");
    u8g2.drawHLine(0, 9, 128);
    return;
  }
  DateTime now = localDisplayTime(utcEpoch);
  static const char* days[7] = {"SUN","MON","TUE","WED","THU","FRI","SAT"};
  const char* tag = cfg.timeSyncedUtc ? days[now.dayOfTheWeek() % 7] : "SYN";
  char buf[32];
  snprintf(buf, sizeof(buf), "%04d.%02d.%02d %02d:%02d:%02d %s",
    now.year(), now.month(), now.day(),
    now.hour(), now.minute(), now.second(),
    tag);
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(1, 7, buf);
  u8g2.drawHLine(0, 9, 128);
}

void drawPageIndicator(int currentPage, int totalPages, int x = INDICATOR_X) {
  if (totalPages <= 0) return;
  int maxShow = min(totalPages, INDICATOR_MAX);
  int activeDot = currentPage;
  if (totalPages > INDICATOR_MAX && totalPages > 1) {
    activeDot = (currentPage * (maxShow - 1)) / (totalPages - 1);
  }
  for (int i = 0; i < maxShow; i++) {
    int y = INDICATOR_Y0 + i * INDICATOR_DY;
    if (i == activeDot) u8g2.drawBox(x, y, 3, 3);
    else                u8g2.drawPixel(x + 1, y + 1);
  }
}

void drawPinInput(const char* title, bool showChars = false,
                  bool showTimer = true, bool showFail = false,
                  const char* subtitle = nullptr) {
  u8g2.setFont(u8g2_font_helvB10_tr);
  int tw = u8g2.getStrWidth(title);
  u8g2.drawStr((128 - tw) / 2, 20, title);

  if (subtitle && subtitle[0] != '\0') {
    u8g2.setFont(u8g2_font_5x7_tf);
    int sw = u8g2.getStrWidth(subtitle);
    u8g2.drawStr((sw < 126) ? (128 - sw) / 2 : 1, 30, subtitle);
  }

  if (showTimer) {
    unsigned long elapsed = millis() - pinInputStart;
    if (elapsed < PIN_TIMEOUT_MS) {
      int rem = (int)((PIN_TIMEOUT_MS - elapsed) / 1000UL);
      char tbuf[16]; snprintf(tbuf, sizeof(tbuf), "%2ds", rem);
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(100, 20, tbuf);
    }
  }

  bool showCurrentChar = showChars &&
    (pinLastCharTime > 0) &&
    (millis() - pinLastCharTime < PIN_CHAR_SHOW_MS);

  u8g2.setFont(u8g2_font_helvB12_tr);
  for (int i = 0; i < PIN_LEN; i++) {
    int x = 24 + i * 22;
    char ch[2] = {'_', 0};
    if (i < pinBufIdx) {
      if (showChars && i == pinBufIdx - 1 && showCurrentChar) ch[0] = pinBuf[i];
      else ch[0] = '*';
    }
    int cw = u8g2.getStrWidth(ch);
    u8g2.drawStr(x + (8 - cw) / 2, 46, ch);
  }

  if (showFail && pinFailCount > 0) {
    char fbuf[20]; snprintf(fbuf, sizeof(fbuf), "Fail:%d/%d", pinFailCount, MAX_PIN_FAIL_PERM);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(36, 62, fbuf);
  }
}

// ============================================================
// 11. 主介面與子選單繪製
// ============================================================
void drawFidoPrompt(const FidoPromptSnapshot& snap) {
  const char* title = "FIDO REQUEST";
  switch (static_cast<skey::fido::UpOp>(snap.op)) {
    case skey::fido::UpOp::REGISTER: title = "FIDO REGISTER"; break;
    case skey::fido::UpOp::SIGN_IN:  title = "FIDO SIGN IN";  break;
    case skey::fido::UpOp::SELECT:   title = "FIDO SELECT";   break;
    case skey::fido::UpOp::RESET:    title = "FIDO RESET";    break;
  }

  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 10, title);

  uint32_t nowMs = static_cast<uint32_t>(millis());
  int32_t remMs = static_cast<int32_t>(snap.deadlineMs - nowMs);
  int remSec = (remMs > 0) ? static_cast<int>((remMs + 999L) / 1000L) : 0;
  char tbuf[16];
  snprintf(tbuf, sizeof(tbuf), "%2ds", remSec);
  int tw = u8g2.getStrWidth(tbuf);
  u8g2.drawStr(126 - tw, 10, tbuf);
  u8g2.drawHLine(0, 13, 128);

  char rpDisp[22];
  size_t rpLen = strlen(snap.rpId);
  if (rpLen > 21) {
    snprintf(rpDisp, sizeof(rpDisp), "..%s", snap.rpId + (rpLen - 19));
  } else {
    strncpy(rpDisp, snap.rpId, sizeof(rpDisp) - 1);
    rpDisp[sizeof(rpDisp) - 1] = '\0';
  }
  u8g2.setFont(u8g2_font_6x10_tf);
  int rw = u8g2.getStrWidth(rpDisp);
  u8g2.drawStr((rw < 126) ? (128 - rw) / 2 : 1, 29, rpDisp);

  if (snap.userName[0] != '\0') {
    char usrDisp[25];
    size_t uLen = strlen(snap.userName);
    if (uLen < sizeof(usrDisp)) {
      memcpy(usrDisp, snap.userName, uLen + 1);
    } else {
      size_t keep = sizeof(usrDisp) - 3; // head + ".." + '\0'
      while (keep > 0 && (static_cast<uint8_t>(snap.userName[keep]) & 0xC0U) == 0x80U) {
        --keep;
      }
      if (keep > 0) memcpy(usrDisp, snap.userName, keep);
      usrDisp[keep] = '.';
      usrDisp[keep + 1] = '.';
      usrDisp[keep + 2] = '\0';
    }
    u8g2.setFont(u8g2_font_5x7_tf);
    int uw = u8g2.getStrWidth(usrDisp);
    u8g2.drawStr((uw < 126) ? (128 - uw) / 2 : 1, 44, usrDisp);
  }

  u8g2.drawHLine(0, 54, 128);
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(10, 63, "K3:Confirm  K4:Deny");
}

void drawBlePairPrompt(const BlePairPromptSnapshot& snap) {
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 10, snap.needConfirm ? "BLE PAIR?" : "BLE PASSKEY");

  uint32_t nowMs = static_cast<uint32_t>(millis());
  int32_t remMs = static_cast<int32_t>(snap.deadlineMs - nowMs);
  int remSec = (remMs > 0) ? static_cast<int>((remMs + 999L) / 1000L) : 0;
  char tbuf[16];
  snprintf(tbuf, sizeof(tbuf), "%2ds", remSec);
  int tw = u8g2.getStrWidth(tbuf);
  u8g2.drawStr(126 - tw, 10, tbuf);
  u8g2.drawHLine(0, 13, 128);

  char pbuf[16];
  snprintf(pbuf, sizeof(pbuf), "%03lu %03lu",
           (unsigned long)((snap.passkey / 1000U) % 1000U),
           (unsigned long)(snap.passkey % 1000U));
  u8g2.setFont(u8g2_font_logisoso20_tn);
  int pw = u8g2.getStrWidth(pbuf);
  u8g2.drawStr((pw < 126) ? (128 - pw) / 2 : 1, 44, pbuf);

  u8g2.drawHLine(0, 54, 128);
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(snap.needConfirm ? 10 : 6, 63,
               snap.needConfirm ? "K3:Confirm  K4:Deny" : "Enter on host K4:Back");
}

static void drawKeyIcon(int x, int y) {
  u8g2.drawFrame(x, y, 5, 5);
  u8g2.drawHLine(x + 5, y + 2, 6);
  u8g2.drawVLine(x + 8, y + 3, 2);
  u8g2.drawVLine(x + 10, y + 3, 2);
}

void drawBrowse(uint32_t totpEpoch) {
  drawClockBar(totpEpoch);
  const bool fidoOnly = (cfg.usbMode == USB_MODE_FIDO_ONLY);
  const bool btConn = skeyBleKbdIsConnected();
  const bool btOn   = skeyBleKbdIsRunning();
  if (accounts.empty()) {
    u8g2.setFont(u8g2_font_helvB10_tr);
    u8g2.drawStr(34, 38, "No Accounts");
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(10, 52, "Hold K4: Config Mode");
    if (fidoOnly && !btConn) u8g2.drawStr(28, 62, "USB: FIDO-Only");
    else if (btConn) u8g2.drawStr(38, 62, "BT: Connected");
    else if (btOn) u8g2.drawStr(38, 62, "BT: Waiting");
    return;
  }
  if (currentAccIdx < 0 || currentAccIdx >= (int)accounts.size()) currentAccIdx = 0;
  Account& a = accounts[currentAccIdx];
  String name   = decrypt(a.lb);
  String user   = decrypt(a.un);
  String secret = decrypt(a.sc);
  ScopedStringWipe wipeUser{user};
  ScopedStringWipe wipeSecret{secret};
  bool hasPk = g_fidoStore.hasMatchingPasskey(name.c_str(), user.c_str());

  u8g2.setFont(u8g2_font_helvB10_tr);
  int w = u8g2.getStrWidth(name.c_str());
  if (hasPk) {
    drawKeyIcon(2, 18);
    if (w > 98) { u8g2.setFont(u8g2_font_6x10_tf); w = u8g2.getStrWidth(name.c_str()); }
    int tx = 16 + max(0, (100 - w) / 2);
    u8g2.setCursor(tx, 26); u8g2.print(name);
  } else {
    if (w > 108) { u8g2.setFont(u8g2_font_6x10_tf); w = u8g2.getStrWidth(name.c_str()); }
    u8g2.setCursor((118 - w) / 2, 26); u8g2.print(name);
  }

  if (totpEpoch == 0) {
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(18, 46, "RTC Read Error");
    if (btOn) {
      u8g2.setFont(u8g2_font_4x6_tf);
      u8g2.drawStr(98, 59, btConn ? "BT" : "bt");
    }
    if (fidoOnly) {
      u8g2.setFont(u8g2_font_4x6_tf);
      u8g2.drawStr(42, 60, "FIDO-Only");
    }
  } else {
    String code;
    ScopedStringWipe wipeCode{code};
    if (makeTotpCode(secret, totpEpoch, code)) {
      u8g2.setFont(u8g2_font_logisoso20_tn);
      int cw = u8g2.getStrWidth(code.c_str());
      u8g2.setCursor((118 - cw) / 2, 50); u8g2.print(code);
      if (btOn || fidoOnly) {
        u8g2.drawFrame(6, 54, 88, 5);
        int fill = map((long)(totpEpoch % 30UL), 0, 30, 0, 86);
        if (fill > 0) u8g2.drawBox(7, 55, fill, 3);
        u8g2.setFont(u8g2_font_4x6_tf);
        u8g2.drawStr(98, 59, btConn ? "BT" : (btOn ? "bt" : "FIDO"));
      } else {
        u8g2.drawFrame(6, 54, 108, 5);
        int fill = map((long)(totpEpoch % 30UL), 0, 30, 0, 106);
        if (fill > 0) u8g2.drawBox(7, 55, fill, 3);
      }
    } else {
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.drawStr(21, 46, secret.isEmpty() ? "No TOTP Key" : "Invalid TOTP Key");
      if (btOn) {
        u8g2.setFont(u8g2_font_4x6_tf);
        u8g2.drawStr(98, 59, btConn ? "BT" : "bt");
      }
      if (fidoOnly) {
        u8g2.setFont(u8g2_font_4x6_tf);
        u8g2.drawStr(42, 60, "FIDO-Only");
      }
    }
  }

  drawPageIndicator(currentAccIdx, (int)accounts.size());
}

void drawFillMenu() {
  const char* items[FILL_MENU_COUNT] = {
    "1. Password",
    "2. Acct+PW (Ent)",
    "3. Acct+PW (Tab)",
    "4. TOTP Code"
  };
  const bool canToggle = (cfg.usbMode != USB_MODE_FIDO_ONLY &&
                          (activeFillOverBle || isBleAutoTypeActive()));
  u8g2.setFont(u8g2_font_6x10_tf);
  if (canToggle) {
    u8g2.drawStr(4, 10, activeFillOverBle ? "MODE [BT]  K4:USB" : "MODE [USB] K4:BT");
  } else {
    u8g2.drawStr(14, 10, activeFillOverBle ? "SELECT MODE [BT]" : "SELECT MODE [USB]");
  }
  u8g2.drawHLine(0, 13, 128);
  u8g2.setFont(u8g2_font_6x10_tf);
  for (int i = 0; i < FILL_MENU_COUNT; i++) {
    int y = 25 + i * 12;
    if (i == fillMenuSel) {
      u8g2.drawBox(0, y - 9, 128, 11);
      u8g2.setDrawColor(0); u8g2.drawStr(4, y, items[i]); u8g2.setDrawColor(1);
    } else {
      u8g2.drawStr(4, y, items[i]);
    }
  }
}

void drawFillDone() {
  u8g2.setFont(u8g2_font_helvB10_tr);
  int lw = u8g2.getStrWidth(fillDoneLabel.c_str());
  if (lw > 120) { u8g2.setFont(u8g2_font_6x10_tf); lw = u8g2.getStrWidth(fillDoneLabel.c_str()); }
  u8g2.drawStr((128 - lw) / 2, 16, fillDoneLabel.c_str());
  u8g2.drawCircle(64, 38, 12);
  u8g2.drawLine(57, 38, 62, 44);
  u8g2.drawLine(62, 44, 72, 30);
  u8g2.setFont(u8g2_font_6x10_tf);
  int mw = u8g2.getStrWidth(fillDoneMode.c_str());
  u8g2.drawStr((128 - mw) / 2, 60, fillDoneMode.c_str());
}

void drawPasskeyList() {
  std::vector<FidoRkMeta> list;
  g_fidoStore.copyCachedResidentKeyMeta(list);
  int total = (int)list.size();

  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 10, "PASSKEYS");
  char idxBuf[20];
  if (total == 0) {
    snprintf(idxBuf, sizeof(idxBuf), "[0/%u]", (unsigned)g_fidoStore.maxResidentKeys());
  } else {
    if (passkeySel < 0 || passkeySel >= total) passkeySel = 0;
    snprintf(idxBuf, sizeof(idxBuf), "[%d/%d]", passkeySel + 1, total);
  }
  int iw = u8g2.getStrWidth(idxBuf);
  u8g2.drawStr(114 - iw, 10, idxBuf);
  u8g2.drawHLine(0, 12, 118);

  if (total == 0) {
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(24, 36, "No Passkeys");
  } else {
    const FidoRkMeta& m = list[passkeySel];
    drawKeyIcon(2, 20);
    char rpDisp[19];
    size_t rpLen = strlen(m.rpId);
    if (rpLen < sizeof(rpDisp)) {
      memcpy(rpDisp, m.rpId, rpLen + 1);
    } else {
      size_t tailMax = sizeof(rpDisp) - 3; // ".." + tail + '\0'
      size_t start = rpLen - tailMax;
      while (start < rpLen && (static_cast<uint8_t>(m.rpId[start]) & 0xC0U) == 0x80U) {
        ++start;
      }
      rpDisp[0] = '.';
      rpDisp[1] = '.';
      size_t tailLen = rpLen - start;
      if (tailLen > 0) memcpy(rpDisp + 2, m.rpId + start, tailLen);
      rpDisp[2 + tailLen] = '\0';
    }
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(16, 26, rpDisp);

    const char* primary = m.userDisplayName[0] ? m.userDisplayName : m.userName;
    if (primary[0]) {
      char uDisp[23];
      strncpy(uDisp, primary, sizeof(uDisp) - 1);
      uDisp[sizeof(uDisp) - 1] = '\0';
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(2, 38, uDisp);
    }

    // 顯示對應的 Vault 帳號名稱（若有）或第二帳號／HMAC 標籤
    String matchedVault;
    for (const auto& a : accounts) {
      String lb = decrypt(a.lb);
      String un = decrypt(a.un);
      ScopedStringWipe wu{un};
      if (skey::matchesPasskeyAccount(lb.c_str(), un.c_str(), m.rpId, m.userName, m.userDisplayName)) {
        matchedVault = lb;
        break;
      }
    }
    u8g2.setFont(u8g2_font_5x7_tf);
    if (!matchedVault.isEmpty()) {
      String line3 = "Vault: " + matchedVault;
      if (line3.length() > 22) line3 = line3.substring(0, 22);
      u8g2.drawStr(2, 50, line3.c_str());
    } else if (m.hmacSecret) {
      u8g2.drawStr(2, 50, "Ext: hmac-secret");
    } else if (m.userDisplayName[0] && m.userName[0] && strcmp(m.userDisplayName, m.userName) != 0) {
      char u2[23];
      strncpy(u2, m.userName, sizeof(u2) - 1);
      u2[sizeof(u2) - 1] = '\0';
      u8g2.drawStr(2, 50, u2);
    }
    drawPageIndicator(passkeySel, total);
  }

  u8g2.drawHLine(0, 56, 118);
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(2, 63, "K1/2:Nav  K4-Hold:Back");
}

void drawSysMenu() {
  const char* labels[SYS_MENU_COUNT] = {
    "Brightness",
    "Vibration",
    "USB Mode",
    "USB Notify",
    "AP Pass",
    "BLE KBD",
    "BLE Pair",
    "BLE Clear",
    "Passkeys",
    "FIDO Backup",
    "Recovery Code",
    "Reset PIN",
    "Factory Reset"
  };
  const size_t rkCnt = g_fidoStore.residentKeyCount();
  const bool fidoBkLocked = (rkCnt > 0);
  const int bleBondCnt = skeyBleKbdBondCount();

  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 10, "SYSTEM MENU");
  char idxBuf[24]; snprintf(idxBuf, sizeof(idxBuf), "[%d/%d]", sysMenuSel + 1, SYS_MENU_COUNT);
  int iw = u8g2.getStrWidth(idxBuf);
  u8g2.drawStr(114 - iw, 10, idxBuf);
  u8g2.drawHLine(0, 12, 128);

  struct { int sel; int y; bool isCurrent; } rows[3] = {
    { sysMenuSel - 1, 26, false },
    { sysMenuSel,     40, true  },
    { sysMenuSel + 1, 54, false },
  };

  for (auto& row : rows) {
    if (row.sel < 0 || row.sel >= SYS_MENU_COUNT) continue;
    if (row.isCurrent) {
      u8g2.drawBox(0, row.y - 10, 118, 13);
      u8g2.setDrawColor(0);
      u8g2.setFont(u8g2_font_6x10_tf);
    } else {
      u8g2.setFont(u8g2_font_5x7_tf);
    }

    if (row.sel == 0 || row.sel == 1) {
      uint8_t val = (row.sel == 0) ? cfg.brightness : cfg.vibration;
      char lvlBuf[16]; snprintf(lvlBuf, sizeof(lvlBuf), "< %d >", (int)val + 1);
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(lvlBuf);
      u8g2.drawStr(115 - lw, row.y, lvlBuf);
    } else if (row.sel == 2) {
      const char* modeStr = (cfg.usbMode == USB_MODE_FIDO_ONLY) ? "< FIDO >" : "< Hybrid >";
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(modeStr);
      u8g2.drawStr(115 - lw, row.y, modeStr);
    } else if (row.sel == 3) {
      const char* ntfStr = cfg.webUsbNotify ? "< ON >" : "< OFF >";
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(ntfStr);
      u8g2.drawStr(115 - lw, row.y, ntfStr);
    } else if (row.sel == 4) {
      bool showFixed = (sysMenuEditing && row.isCurrent) ? (sysEditBackupVal == 1) : cfg.apFixedMode;
      const char* apStr = showFixed ? "< Fix >" : "< Rand >";
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(apStr);
      u8g2.drawStr(115 - lw, row.y, apStr);
    } else if (row.sel == 5) {
      bool showOn = (sysMenuEditing && row.isCurrent) ? (sysEditBackupVal == 1) : cfg.bleKbdEnabled;
      const char* btStr = showOn ? "< ON >" : "< OFF >";
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(btStr);
      u8g2.drawStr(115 - lw, row.y, btStr);
    } else if (row.sel == 6) {
      char pBuf[16];
      uint32_t rem = skeyBleKbdPairWindowRemainingSec();
      if (!cfg.bleKbdEnabled) snprintf(pBuf, sizeof(pBuf), "[OFF]");
      else if (rem > 0) snprintf(pBuf, sizeof(pBuf), "[%lus]", (unsigned long)rem);
      else if (bleBondCnt < 0) snprintf(pBuf, sizeof(pBuf), "[-]");
      else if (bleBondCnt >= CONFIG_BT_NIMBLE_MAX_BONDS) snprintf(pBuf, sizeof(pBuf), "[Full]");
      else snprintf(pBuf, sizeof(pBuf), "[Ready]");
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(pBuf);
      u8g2.drawStr(115 - lw, row.y, pBuf);
    } else if (row.sel == 7) {
      char bBuf[16];
      if (bleBondCnt >= 0) snprintf(bBuf, sizeof(bBuf), "[%d]", bleBondCnt);
      else snprintf(bBuf, sizeof(bBuf), "[-]");
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(bBuf);
      u8g2.drawStr(115 - lw, row.y, bBuf);
    } else if (row.sel == 8) {
      char cntBuf[16];
      snprintf(cntBuf, sizeof(cntBuf), "%u/%u", (unsigned)rkCnt, (unsigned)g_fidoStore.maxResidentKeys());
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(cntBuf);
      u8g2.drawStr(115 - lw, row.y, cntBuf);
    } else if (row.sel == 9) {
      auto pol = g_fidoStore.getBackupPolicy();
      const char* polStr;
      if (fidoBkLocked) {
        polStr = (pol == skey::fido::BackupPolicy::EXPORTABLE_SEED) ? "[Exp]" : "[HW]";
      } else {
        polStr = (sysMenuEditing && row.isCurrent)
                     ? (sysEditBackupVal == 1 ? "< Exp >" : "< HW >")
                     : (pol == skey::fido::BackupPolicy::EXPORTABLE_SEED ? "< Exp >" : "< HW >");
      }
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(polStr);
      u8g2.drawStr(115 - lw, row.y, polStr);
    } else {
      u8g2.drawStr(3, row.y, labels[row.sel]);
    }

    if (row.isCurrent) u8g2.setDrawColor(1);
  }

  u8g2.drawHLine(0, 56, 118);
  u8g2.setFont(u8g2_font_5x7_tf);
  if (sysMenuEditing) {
    u8g2.drawStr(2, 63, "K1/2 K3:Save K4H:Back");
  } else if (sysMenuSel == 9 && fidoBkLocked) {
    u8g2.drawStr(2, 63, "Locked: Clear Passkeys");
  } else {
    u8g2.drawStr(2, 63, "K3:OK  K4-Hold:Back");
  }

  drawPageIndicator(sysMenuSel, SYS_MENU_COUNT);
}

void drawConfig() {
  if (configPage == 0) {
    // Page 1: 完整留白 QR Code（Version 3, scale 2 -> 58x58px，四周 4px 靜區）
    u8g2.setDrawColor(1);
    u8g2.drawBox(26, 0, 66, 64);
    QRCode q; uint8_t qd[qrcode_getBufferSize(3)];
    String escPw = escapeWifiQr(wifiPassword);
    ScopedStringWipe wipeEsc{escPw};
    char qrBuf[72];
    snprintf(qrBuf, sizeof(qrBuf), "WIFI:S:SKey-Admin;T:WPA;P:%s;;", escPw.c_str());
    qrcode_initText(&q, qd, 3, 0, qrBuf);
    skey::secureZero(qrBuf, sizeof(qrBuf));
    int scale = 2;
    int offX = 30;
    int offY = 3;
    u8g2.setDrawColor(0);
    for (uint8_t y = 0; y < q.size; y++)
      for (uint8_t x = 0; x < q.size; x++)
        if (qrcode_getModule(&q, x, y))
          u8g2.drawBox(offX + x * scale, offY + y * scale, scale, scale);
    skey::secureZero(qd, sizeof(qd));
    u8g2.setDrawColor(1);
    u8g2.setFont(u8g2_font_4x6_tf);
    u8g2.drawStr(2, 10, "WiFi");
    u8g2.drawStr(2, 19, "QR");
    u8g2.drawStr(2, 38, "1/2");
    u8g2.drawStr(2, 50, "K1/2");
    u8g2.drawStr(2, 59, "Info");
    drawPageIndicator(0, 2);
  } else {
    // Page 2: SSID 與密碼
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(2, 10, "AP INFO");
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(76, 10, cfg.apFixedMode ? "FIX 2/2" : "DYN 2/2");
    u8g2.drawHLine(0, 12, 118);

    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(2, 26, "SSID:");
    u8g2.drawStr(34, 26, "SKey-Admin");

    u8g2.drawStr(2, 40, "PW:");
    size_t pwLen = strlen(wifiPassword);
    if (pwLen <= 14) {
      u8g2.drawStr(24, 40, wifiPassword);
    } else {
      char l1[15];
      strncpy(l1, wifiPassword, 14); l1[14] = '\0';
      u8g2.drawStr(24, 40, l1);
      skey::secureZero(l1, sizeof(l1));
      u8g2.drawStr(24, 51, wifiPassword + 14);
    }

    u8g2.drawHLine(0, 56, 118);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(2, 63, "K1/2:QR  K4H:Exit");
    drawPageIndicator(1, 2);
  }
}

void drawWebConnected() {
  u8g2.setFont(u8g2_font_helvB10_tr);
  u8g2.drawStr(14, 28, "Web Connected");
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(20, 44, "Management active");
}

void drawFirstBoot(const String& code) {
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(10, 11, "FIRST BOOT");
  u8g2.drawStr(4,  23, "Write down this code:");
  u8g2.drawHLine(0, 26, 128);
  u8g2.setFont(u8g2_font_helvB12_tr);
  u8g2.drawStr(14, 43, code.substring(0, 6).c_str());
  u8g2.drawStr(14, 59, code.substring(6).c_str());
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(72, 63, "Any key...");
}

void drawRecoveryInput() {
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(8, 11, "RECOVERY CODE");
  u8g2.drawHLine(0, 13, 128);

  u8g2.setFont(u8g2_font_helvB10_tr);
  for (int i = 0; i < RECOVERY_LEN; i++) {
    int row = i / 6;
    int col = i % 6;
    int x = 4 + col * 20;
    int y = 30 + row * 18;
    u8g2.drawFrame(x, y - 11, 16, 13);
    char ch[2] = {'_', 0};
    if (i < rcBufIdx) {
      if (i == rcBufIdx - 1 &&
          pinLastCharTime > 0 &&
          (millis() - pinLastCharTime < PIN_CHAR_SHOW_MS)) {
        ch[0] = rcBuf[i];
      } else {
        ch[0] = '*';
      }
    }
    int cw = u8g2.getStrWidth(ch);
    u8g2.drawStr(x + (16 - cw) / 2, y, ch);
  }

  u8g2.setFont(u8g2_font_5x7_tf);
  if (rcFailCount > 0) {
    char fbuf[24]; snprintf(fbuf, sizeof(fbuf), "Fail:%d/%d", rcFailCount, MAX_RC_FAIL_WIPE);
    u8g2.drawStr(2, 63, fbuf);
  } else {
    u8g2.drawStr(2, 63, "1/2/3/A/B/C  DEL K4");
  }
}

// ============================================================
// 12. 網頁伺服器
// ============================================================
void sendNoCacheHeaders() {
  server.sendHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
  server.sendHeader("Pragma", "no-cache");
  server.sendHeader("X-Content-Type-Options", "nosniff");
  server.sendHeader("X-Frame-Options", "DENY");
  server.sendHeader("Referrer-Policy", "no-referrer");
  server.sendHeader("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
}

void invalidateWebSession() {
  webSessionValid = false;
  webSessionExpiry = 0;
  webSessionAbsExpiry = 0;
  skey::secureZero(webSessionToken, sizeof(webSessionToken));
  pinChangeSessExpiry = 0;
  skey::secureZero(pinChangeSession, sizeof(pinChangeSession));
}

void generateSessionToken() {
  const char* c = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (int i = 0; i < 32; i++) {
    webSessionToken[i] = c[skey::randomIndex(36, espRngWrap)];
  }
  webSessionToken[32] = '\0';
  unsigned long now = millis();
  webSessionValid     = true;
  webSessionExpiry    = nonZeroMs(now + WEB_SESSION_MS);
  webSessionAbsExpiry = nonZeroMs(now + WEB_SESSION_ABS_MS);
  skey::secureZero(pinChangeSession, sizeof(pinChangeSession));
  pinChangeSessExpiry = 0;
}

bool checkSession() {
  if (!cfg.isInitialized || pinLocked || rcWipePending || isLockActive(pinLockUntil, millis())) return false;
  if (!webSessionValid) return false;
  unsigned long now = millis();
  if (!skey::isTimeActive((uint32_t)webSessionExpiry, (uint32_t)now) ||
      !skey::isTimeActive((uint32_t)webSessionAbsExpiry, (uint32_t)now)) {
    invalidateWebSession();
    return false;
  }
  std::string cookieVal;
  String hdr = server.header("Cookie");
  if (!skey::extractCookieValue(std::string(hdr.c_str()), "sk", cookieVal)) return false;
  return skey::ctEqualBytes(cookieVal.data(), cookieVal.size(),
                            webSessionToken, strlen(webSessionToken));
}

String getCsrfToken() {
  std::string src = std::string(webSessionToken) + ":csrf";
  skey::ScopedStdStringWipe wipeSrc{src};
  std::string hex = skey::sha256HexBytes(
      reinterpret_cast<const uint8_t*>(src.data()), src.size());
  skey::ScopedStdStringWipe wipeHex{hex};
  return String(hex.substr(0, 32).c_str());
}

bool checkCsrf() {
  if (!checkSession()) return false;
  String provided = server.arg("_csrf");
  String expected = getCsrfToken();
  return skey::ctEqualBytes(provided.c_str(), provided.length(),
                            expected.c_str(), expected.length());
}

bool hasActivePinChangeSession() {
  size_t tokLen = strlen(webSessionToken);
  size_t pcLen  = strlen(pinChangeSession);
  if (tokLen == 0 || pcLen == 0) return false;
  if (!skey::isTimeActive((uint32_t)pinChangeSessExpiry, (uint32_t)millis())) {
    skey::secureZero(pinChangeSession, sizeof(pinChangeSession));
    pinChangeSessExpiry = 0;
    return false;
  }
  if (!skey::ctEqualBytes(pinChangeSession, pcLen, webSessionToken, tokLen)) {
    skey::secureZero(pinChangeSession, sizeof(pinChangeSession));
    pinChangeSessExpiry = 0;
    return false;
  }
  return true;
}

String escHtml(const String& s) {
  std::string out = skey::escapeHtmlStr(std::string(s.c_str()));
  return String(out.c_str());
}

bool parseAccountIdArg(int& outIdx) {
  if (!server.hasArg("id") || accounts.empty()) return false;
  uint32_t targetId = 0;
  if (!skey::parseStrictUint32(std::string(server.arg("id").c_str()),
                               targetId, 1UL, 0xFFFFFFFFUL)) {
    return false;
  }
  for (size_t i = 0; i < accounts.size(); ++i) {
    if (accounts[i].id == targetId) {
      outIdx = (int)i;
      return true;
    }
  }
  return false;
}

String htmlHead(const char* title) {
  return String("<!DOCTYPE html><html lang='zh-Hant'><head>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<meta charset='utf-8'><title>") + escHtml(String(title)) + "</title>"
    "<style>"
    ":root{--bg:#0b0f17;--card:#131a26;--card2:#192233;--border:#232f45;--accent:#38bdf8;"
    "--danger:#f43f5e;--ok:#22c55e;--text:#e5edf7;--sub:#8b9bb4;}"
    "*{box-sizing:border-box;}"
    "body{font-family:system-ui,-apple-system,sans-serif;background:radial-gradient(circle at top,#132038 0%,var(--bg) 55%);"
    "color:var(--text);padding:14px;max-width:560px;margin:auto;min-height:100vh;}"
    "h2{color:var(--accent);margin:0;font-size:20px;letter-spacing:.2px;}"
    "h3{margin:0 0 8px;font-size:15px;color:var(--text);}"
    "hr{border:none;border-top:1px solid var(--border);margin:14px 0;}"
    ".hdr{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:12px;}"
    ".pills{display:flex;gap:6px;flex-wrap:wrap;}"
    ".pill{padding:3px 9px;border-radius:999px;font-size:11px;font-weight:600;"
    "background:var(--card2);border:1px solid var(--border);color:var(--sub);}"
    ".pill.ok{color:#86efac;border-color:#166534;background:rgba(34,197,94,.12);}"
    ".card{background:var(--card);border:1px solid var(--border);border-radius:14px;"
    "padding:14px;margin-bottom:12px;}"
    ".acc-card{background:var(--card2);border:1px solid var(--border);border-radius:12px;"
    "padding:11px 13px;margin-bottom:9px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;}"
    ".acc-info{min-width:140px;flex:1;}"
    ".acc-title{font-weight:700;font-size:15px;display:flex;align-items:center;gap:6px;flex-wrap:wrap;}"
    ".tag{font-size:10px;padding:1px 6px;border-radius:6px;background:rgba(56,189,248,.14);color:var(--accent);}"
    "input{width:100%;padding:10px 12px;margin:5px 0 8px;background:#0e1420;"
    "border:1px solid var(--border);border-radius:10px;color:var(--text);font-size:14px;outline:none;}"
    "input:focus{border-color:var(--accent);box-shadow:0 0 0 2px rgba(56,189,248,.18);}"
    "button{padding:8px 13px;border:1px solid var(--border);border-radius:10px;cursor:pointer;"
    "font-size:13px;font-weight:600;margin:2px;background:var(--card2);color:var(--text);transition:transform .08s,opacity .15s;}"
    "button:active{transform:scale(.97);}"
    "button:disabled{opacity:.5;cursor:not-allowed;}"
    ".btn-ok{background:var(--ok);color:#042410;border-color:transparent;}"
    ".btn-danger{background:var(--danger);color:#fff;border-color:transparent;}"
    ".btn-blue{background:var(--accent);color:#062032;border-color:transparent;}"
    ".btn-sm{padding:6px 10px;font-size:12px;border-radius:8px;margin:0;}"
    ".btn-full{width:100%;margin:8px 0 2px;padding:11px;}"
    ".sub{color:var(--sub);font-size:12px;}"
    ".row{display:flex;gap:6px;align-items:center;flex-wrap:wrap;}"
    ".between{display:flex;justify-content:space-between;align-items:center;gap:8px;}"
    ".pin-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;max-width:260px;margin:12px auto;}"
    ".pin-btn{height:56px;font-size:22px;font-weight:800;background:#0e1420;color:var(--accent);"
    "border:2px solid rgba(56,189,248,.5);border-radius:12px;margin:0;}"
    ".pin-display{font-size:28px;letter-spacing:12px;text-align:center;font-family:ui-monospace,monospace;"
    "padding:10px;color:var(--accent);background:#0e1420;border:1px solid var(--border);border-radius:12px;min-height:50px;}"
    ".msg-error{color:#fda4af;font-size:13px;margin:6px 0;min-height:18px;text-align:center;}"
    ".chk-row{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--sub);margin:0 0 10px;}"
    ".chk-row input{width:auto;margin:0;}"
    ".rev-box{display:none;margin:4px 0 8px;padding:8px 10px;background:#090d14;"
    "border:1px dashed var(--accent);border-radius:8px;font-family:ui-monospace,monospace;word-break:break-all;font-size:13px;}"
    "summary{cursor:pointer;font-weight:700;color:var(--accent);padding:4px 0;}"
    "#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%) translateY(18px);"
    "background:#172235;border:1px solid var(--border);color:var(--text);padding:9px 16px;"
    "border-radius:999px;font-size:13px;font-weight:600;opacity:0;pointer-events:none;"
    "transition:opacity .2s,transform .2s;z-index:50;box-shadow:0 8px 24px rgba(0,0,0,.45);}"
    "#toast.show{opacity:1;transform:translateX(-50%) translateY(0);}"
    "</style>"
    "<script>"
    "function sToast(m,c){var t=document.getElementById('toast');if(!t)return;"
    "t.textContent=m;t.style.borderColor=c||'#232f45';t.className='show';"
    "clearTimeout(t._t);t._t=setTimeout(function(){t.className='';},2400);}"
    "</script></head><body><div id='toast'></div>";
}

String pinInputWidget(const String& inputId, const String& displayId,
                      const String& submitFn = "") {
  String h = "<div class='pin-display' id='" + displayId + "'>_ _ _ _</div>";
  h += "<div class='pin-grid'>";
  const char* btns[] = {"1","2","3","A","B","C"};
  for (int i = 0; i < 6; i++) {
    h += String("<button type='button' class='pin-btn' onclick=\"pinAdd_")
      + inputId + "('" + btns[i] + "')\">" + btns[i] + "</button>";
  }
  h += "</div><div class='row' style='justify-content:center'>";
  h += "<button type='button' style='min-width:86px;' "
       "onclick=\"pinDel_" + inputId + "()\">DEL</button>";
  if (!submitFn.isEmpty()) {
    h += "<button type='button' class='btn-ok' style='min-width:100px;' "
         "onclick=\"" + submitFn + "\">OK</button>";
  }
  h += "</div><input type='hidden' id='" + inputId + "' name='" + inputId + "'>";
  h += "<script>";
  h += "var _p_" + inputId + "=[];";
  h += "function pinAdd_" + inputId + "(c){"
       "if(_p_" + inputId + ".length<4){_p_" + inputId + ".push(c);_upd_" + inputId + "();}}";
  h += "function pinDel_" + inputId + "(){"
       "if(_p_" + inputId + ".length>0){_p_" + inputId + ".pop();_upd_" + inputId + "();}}";
  h += "function _upd_" + inputId + "(){"
       "var arr=_p_" + inputId + ";var d='';"
       "for(var i=0;i<4;i++){"
       "if(i<arr.length-1)d+='* ';"
       "else if(i===arr.length-1)d+=arr[i]+' ';"
       "else d+='_ ';}"
       "document.getElementById('" + displayId + "').innerText=d.trim();"
       "document.getElementById('" + inputId + "').value=arr.join('');}";
  if (!submitFn.isEmpty()) {
    h += "document.addEventListener('keydown',function(e){"
         "var k=e.key.toUpperCase();"
         "if(k==='1'||k==='2'||k==='3'||k==='A'||k==='B'||k==='C')pinAdd_" + inputId + "(k);"
         "else if(e.key==='Backspace')pinDel_" + inputId + "();"
         "else if(e.key==='Enter')" + submitFn + ";});";
  }
  h += "</script>";
  return h;
}

void handleWebRoot() {
  sendNoCacheHeaders();
  if (checkSession()) {
    touchWebActivity();
    server.sendHeader("Location", "/manage", true);
    server.send(302, "text/plain", "");
    return;
  }
  String h = htmlHead("SKey Pro Login");
  h += "<div class='card' style='max-width:360px;margin:28px auto;'>"
       "<h2 style='text-align:center'>&#128273; SKey Pro v3.0</h2>"
       "<p class='sub' style='text-align:center;margin:4px 0 12px'>輸入裝置 PIN（支援鍵盤 1/2/3/A/B/C）</p>";
  if (cfg.apFixedMode) {
    h += "<p class='sub' style='text-align:center;color:#7dd3fc;margin:0 0 8px'>固定 Wi-Fi 模式：送出 PIN 後請在裝置按 K3 確認</p>";
  }
  if (pinLocked) {
    h += "<div class='msg-error'>Device permanently locked. Use Recovery Code on device.</div>";
  } else {
    uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
    if (retryAfter > 0) {
      h += "<div class='msg-error'>PIN locked. Retry after " + String(retryAfter) + "s.</div>";
    }
  }
  h += pinInputWidget("lpin", "lpd", "submitLogin()");
  h += "<div class='msg-error' id='loginErr'></div>";
  h += "</div><script>"
       "function submitLogin(){"
       "var p=document.getElementById('lpin').value;"
       "var err=document.getElementById('loginErr');"
       "err.innerText='';"
       "if(p.length!==4){err.innerText='Enter 4 chars';return;}"
       + String(cfg.apFixedMode ? "err.innerText='請按裝置 K3 確認...';" : "") +
       "fetch('/auth',{method:'POST',"
       "headers:{'Content-Type':'application/x-www-form-urlencoded'},"
       "body:'pin='+encodeURIComponent(p)})"
       ".then(r=>r.json()).then(d=>{"
       "if(d.ok){location.href='/manage';}"
       "else{_p_lpin=[];_upd_lpin();"
       "if(d.denied){err.innerText='已在裝置端拒絕或逾時';}"
       "else if(d.perm){err.innerText='Device permanently locked. Use Recovery Code on device.';}"
       "else if(d.locked){err.innerText='Too many attempts. Locked for '+(d.retryAfter||60)+'s.';}"
       "else{err.innerText='Wrong PIN ('+d.remain+' left)';}}})"
       ".catch(()=>{err.innerText='Connection error';});}"
       "</script></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

static bool promptPhysicalConfirm(const char* title, const char* line1,
                                  const char* line2, uint32_t timeoutMs,
                                  bool forWebUsb);

void handleWebAuth() {
  sendNoCacheHeaders();
  unsigned long now = millis();
  if (pinLocked) {
    invalidateWebSession();
    server.send(429, "application/json",
                "{\"ok\":false,\"locked\":true,\"perm\":true,\"retryAfter\":0,\"remain\":0}");
    return;
  }
  uint32_t activeRetry = remainingLockSeconds(pinLockUntil, now);
  if (activeRetry > 0) {
    int remain = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
    char buf[96];
    snprintf(buf, sizeof(buf),
             "{\"ok\":false,\"locked\":true,\"perm\":false,\"retryAfter\":%lu,\"remain\":%d}",
             (unsigned long)activeRetry, remain);
    server.send(429, "application/json", buf);
    return;
  }

  String pin = server.arg("pin");
  ScopedStringWipe wipePin{pin};
  pin.toUpperCase();
  if (verifyPinString(pin)) {
    notePinSuccess();
    if (cfg.apFixedMode &&
        !promptPhysicalConfirm("AP LOGIN?", "Confirm on SKey", "Fixed AP Mode", 30000, false)) {
      server.send(200, "application/json", "{\"ok\":false,\"denied\":true}");
      markOledDirty();
      return;
    }
    generateSessionToken();
    touchWebActivity();
    server.sendHeader("Set-Cookie",
      String("sk=") + webSessionToken + "; Path=/; HttpOnly; SameSite=Strict");
    server.send(200, "application/json", "{\"ok\":true}");
    webConnectedTime = millis();
    currentMode = MODE_WEB_CONNECTED;
    wakeOled();
    markOledDirty();
    feedback(100, 0x00FF00);
  } else {
    notePinFailure();
    uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
    bool lockedNow = pinLocked || (retryAfter > 0);
    int remain = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
    if (lockedNow) invalidateWebSession();
    char buf[112];
    snprintf(buf, sizeof(buf),
             "{\"ok\":false,\"locked\":%s,\"perm\":%s,\"retryAfter\":%lu,\"remain\":%d}",
             lockedNow ? "true" : "false",
             pinLocked ? "true" : "false",
             (unsigned long)retryAfter, remain);
    server.send(lockedNow ? 429 : 200, "application/json", buf);
  }
}

void handleWebManage() {
  sendNoCacheHeaders();
  if (!checkSession()) {
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
    return;
  }
  touchWebActivity();

  String h = htmlHead("SKey Pro Manage");
  String csrf = getCsrfToken();
  size_t rkCur = g_fidoStore.residentKeyCount();
  size_t rkMax = g_fidoStore.maxResidentKeys();

  h += "<div class='hdr'><h2>&#128273; SKey Pro</h2><div class='pills'>"
       "<span class='pill'>" + String(accounts.size()) + "/" + String(MAX_ACCOUNTS) + " Acct</span>"
       "<span class='pill ok'>FIDO " + String(rkCur) + "/" + String(rkMax) + "</span>"
       "</div></div>";

  String errCode = server.arg("err");
  if (errCode == "totp")       h += "<div class='msg-error'>Invalid TOTP secret (use Base32 A-Z, 2-7).</div>";
  else if (errCode == "label") h += "<div class='msg-error'>Label must be 1-32 valid characters.</div>";
  else if (errCode == "len")   h += "<div class='msg-error'>Input exceeds maximum length.</div>";
  else if (errCode == "ascii") h += "<div class='msg-error'>Username/Password must use printable ASCII characters (USB HID).</div>";
  else if (errCode == "idx")   h += "<div class='msg-error'>Account not found or invalid ID.</div>";
  else if (errCode == "full")  h += "<div class='msg-error'>Account limit reached (max 50).</div>";
  else if (errCode == "save")  h += "<div class='msg-error'>Failed to save vault.</div>";
  else if (errCode == "ap_pw") h += "<div class='msg-error'>AP 密碼需為 8–20 碼可列印 ASCII（且 QR 轉義後 ≤25 字元）。</div>";
  if (server.arg("msg") == "ap_saved") {
    h += "<div class='card' style='color:#86efac;border-color:#166534;padding:9px 12px;font-size:13px'>已更新 Wi-Fi AP 密碼設定（下次重啟 AP 生效）。</div>";
  }

  uint32_t devUtc = rtcEpochNow();
  String devTimeStr = "RTC Read Error";
  if (devUtc > 0) {
    DateTime devLocal = localDisplayTime(devUtc);
    char timeBuf[32];
    snprintf(timeBuf, sizeof(timeBuf), "%04d-%02d-%02d %02d:%02d:%02d",
      devLocal.year(), devLocal.month(), devLocal.day(),
      devLocal.hour(), devLocal.minute(), devLocal.second());
    devTimeStr = String(timeBuf);
  }

  char tzSign = (cfg.timezoneOffsetMinutes < 0) ? '-' : '+';
  int absTz = abs((int)cfg.timezoneOffsetMinutes);
  char tzBuf[16];
  snprintf(tzBuf, sizeof(tzBuf), "UTC%c%d:%02d", tzSign, absTz / 60, absTz % 60);

  bool shownSynced = (devUtc > 0) && cfg.timeSyncedUtc;
  h += "<div class='card between'>"
       "<div><div class='sub'>裝置時間（<span id='devTz'>" + String(tzBuf) + "</span>）</div>"
       "<div style='font-weight:700;font-family:ui-monospace,monospace'>"
       "<span id='devTime'>" + devTimeStr + "</span>"
       "<span id='devSyncBadge' style='color:#fda4af;font-size:11px;font-family:system-ui;" +
       String(shownSynced ? "display:none;" : "") + "'> (未校時)</span></div></div>"
       "<button type='button' id='syncBtn' class='btn-blue btn-sm' onclick='syncTime(true)'>立即校時</button>"
       "</div>";

  h += "<script>"
       "var CSRF='" + csrf + "';"
       "var DEV_UTC=" + String(devUtc) + ";"
       "var DEV_TZ=" + String((int)cfg.timezoneOffsetMinutes) + ";"
       "var DEV_SYNCED=" + String(shownSynced ? "true" : "false") + ";"
       "function _pad2(n){return n<10?'0'+n:''+n;}"
       "function _fmtTz(m){var s=m<0?'-':'+';var a=Math.abs(m);return 'UTC'+s+Math.floor(a/60)+':'+_pad2(a%60);}"
       "function _renderClk(){if(!DEV_UTC)return;var d=new Date((DEV_UTC+DEV_TZ*60)*1000);"
       "document.getElementById('devTime').innerText=d.getUTCFullYear()+'-'+_pad2(d.getUTCMonth()+1)+'-'+_pad2(d.getUTCDate())+' '+_pad2(d.getUTCHours())+':'+_pad2(d.getUTCMinutes())+':'+_pad2(d.getUTCSeconds());}"
       "setInterval(function(){if(DEV_UTC){DEV_UTC++;_renderClk();}},1000);"
       "function syncTime(manual){"
       "  var now=new Date();var utcTs=Math.floor(now.getTime()/1000);var tzMin=-now.getTimezoneOffset();"
       "  fetch('/set_time',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},"
       "    body:'t='+utcTs+'&tz='+tzMin+'&_csrf='+encodeURIComponent(CSRF)})"
       "  .then(function(r){"
       "    if(r.ok){DEV_UTC=utcTs;DEV_TZ=tzMin;DEV_SYNCED=true;"
       "      document.getElementById('devTz').innerText=_fmtTz(tzMin);"
       "      _renderClk();document.getElementById('devSyncBadge').style.display='none';"
       "      if(manual)sToast('時間已同步','#166534');}"
       "    else if(manual)sToast('校時失敗','#9f1239');})"
       "  .catch(function(){if(manual)sToast('連線錯誤','#9f1239');});}"
       "(function(){var n=new Date();var u=Math.floor(n.getTime()/1000);var tz=-n.getTimezoneOffset();"
       "if(!DEV_SYNCED||DEV_UTC===0||Math.abs(u-DEV_UTC)>2||tz!==DEV_TZ){syncTime(false);}})();"
       "</script>";

  h += "<div class='card'><input id='qBox' placeholder='即時搜尋帳號名稱或使用者...' oninput='filterAcc()' style='margin:0 0 10px;'>";
  h += "<div id='accList'>";
  for (int i = 0; i < (int)accounts.size(); i++) {
    String decLb = decrypt(accounts[i].lb);
    String decUn = decrypt(accounts[i].un);
    String lb = escHtml(decLb);
    String un = escHtml(decUn);
    zeroString(decLb);
    zeroString(decUn);
    String idStr = String(accounts[i].id);
    String searchKey = lb + " " + un;
    searchKey.toLowerCase();
    h += "<div class='acc-card' id='acc" + idStr + "' data-id='" + idStr + "' data-q='" + searchKey + "'>";
    h += "<div class='acc-info'><div class='acc-title'>" + lb;
    if (!accounts[i].sc.isEmpty()) h += "<span class='tag'>TOTP</span>";
    if (!accounts[i].pw.isEmpty()) h += "<span class='tag'>PW</span>";
    h += "</div><div class='sub'>" + (un.isEmpty() ? String("(未設定帳號)") : un) + "</div></div>";
    h += "<div class='row'>"
         "<a href='/edit?id=" + idStr + "'><button type='button' class='btn-blue btn-sm'>編輯</button></a>"
         "<button type='button' class='btn-sm' onclick=\"moveAcc(" + idStr + ",'up')\">&#8593;</button>"
         "<button type='button' class='btn-sm' onclick=\"moveAcc(" + idStr + ",'dn')\">&#8595;</button>"
         "<form action='/del' method='POST' style='display:inline;margin:0;'>"
         "<input type='hidden' name='_csrf' value='" + csrf + "'>"
         "<input type='hidden' name='id' value='" + idStr + "'>"
         "<button type='submit' class='btn-danger btn-sm' onclick=\"return confirm('確定刪除？')\">刪除</button>"
         "</form></div></div>";
  }
  h += "</div></div>";

  h += "<script>"
       "function filterAcc(){var q=(document.getElementById('qBox').value||'').trim().toLowerCase();"
       "var cards=document.querySelectorAll('#accList .acc-card');"
       "for(var i=0;i<cards.length;i++){var dq=cards[i].getAttribute('data-q')||'';"
       "cards[i].style.display=(!q||dq.indexOf(q)>=0)?'flex':'none';}}"
       "function moveAcc(id,dir){"
       "  fetch('/'+(dir==='up'?'moveup':'movedown'),{method:'POST',"
       "    headers:{'Content-Type':'application/x-www-form-urlencoded'},"
       "    body:'id='+id+'&_csrf='+encodeURIComponent(CSRF)})"
       "  .then(function(r){if(!r.ok)return;"
       "    var el=document.getElementById('acc'+id);if(!el)return;"
       "    if(dir==='up'&&el.previousElementSibling){el.parentNode.insertBefore(el,el.previousElementSibling);}"
       "    else if(dir==='dn'&&el.nextElementSibling){el.parentNode.insertBefore(el.nextElementSibling,el);}"
       "    sToast('已更新排序','#166534');});}"
       "function genPw(id){var cs='abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_';"
       "if(!window.crypto||!crypto.getRandomValues){sToast('此環境不支援安全亂數','#9f1239');return;}"
       "var lim=0x100000000-(0x100000000%cs.length);var a=new Uint32Array(16);var s='';"
       "while(s.length<16){crypto.getRandomValues(a);for(var i=0;i<a.length&&s.length<16;i++){if(a[i]<lim)s+=cs[a[i]%cs.length];}}"
       "var el=document.getElementById(id);el.type='text';el.value=s;sToast('已產生 16 碼強密碼','#166534');}"
       "</script>";

  if ((int)accounts.size() < MAX_ACCOUNTS) {
    h += "<div class='card'><details><summary>+ 新增帳號</summary>"
         "<form action='/add' method='POST' style='margin-top:10px;'>"
         "<input type='hidden' name='_csrf' value='" + csrf + "'>"
         "<div class='sub'>標籤名稱</div><input name='l' required maxlength='32' placeholder='例如 GitHub / Google'>"
         "<div class='sub'>TOTP 密鑰（Base32，選填）</div><input name='s' maxlength='208' placeholder='Base32 secret (A-Z, 2-7)'>"
         "<div class='sub'>帳號 / Username（ASCII）</div><input name='u' maxlength='64' placeholder='user@example.com'>"
         "<div class='between'><span class='sub'>密碼（ASCII）</span>"
         "<button type='button' class='btn-sm' onclick=\"genPw('addPw')\">隨機產生</button></div>"
         "<input id='addPw' name='p' type='password' maxlength='64' placeholder='密碼'>"
         "<button type='submit' class='btn-ok btn-full'>&#10003; 儲存帳號</button>"
         "</form></details></div>";
  }

  h += "<div class='card'><details><summary>Wi-Fi AP 密碼設定（" +
       String(cfg.apFixedMode ? "固定綁定" : "每次隨機") + "）</summary>"
       "<form action='/appw' method='POST' style='margin-top:10px;'>"
       "<input type='hidden' name='_csrf' value='" + csrf + "'>"
       "<label class='chk-row'><input type='radio' name='mode' value='rand'" +
       String(cfg.apFixedMode ? "" : " checked") + "> 每次開啟 AP 產生隨機 8 碼密碼（預設）</label>"
       "<label class='chk-row'><input type='radio' name='mode' value='fix'" +
       String(cfg.apFixedMode ? " checked" : "") + "> 固定綁定密碼（登入需 PIN + 裝置 K3 確認）</label>"
       "<div class='sub'>自訂固定密碼（8–20 碼 ASCII，留空則自動產生 8 碼）</div>"
       "<input name='pw' type='password' maxlength='20' placeholder='留空自動產生或輸入 8–20 碼'>"
       "<button type='submit' class='btn-blue btn-full'>&#10003; 儲存 AP 設定</button>"
       "</form></details></div>";

  h += "<div class='row' style='justify-content:space-between;margin-top:10px;'>"
       "<a href='/changepin'><button type='button' class='btn-blue'>變更 PIN</button></a>"
       "<form action='/logout' method='POST' style='display:inline;margin:0;'>"
       "<input type='hidden' name='_csrf' value='" + csrf + "'>"
       "<button type='submit'>登出</button>"
       "</form></div></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebLogout() {
  sendNoCacheHeaders();
  if (!checkCsrf()) {
    server.send(403, "text/plain", "Forbidden");
    return;
  }
  touchWebActivity();
  invalidateWebSession();
  server.sendHeader("Set-Cookie", "sk=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
  server.sendHeader("Location", "/", true);
  server.send(302, "text/plain", "");
}

void handleWebSetTime() {
  sendNoCacheHeaders();
  if (!checkCsrf()) { server.send(403, "text/plain", "Forbidden"); return; }
  touchWebActivity();
  if (!server.hasArg("t") || !server.hasArg("tz")) { server.send(400, "text/plain", "Bad Request"); return; }
  uint32_t utcTs = 0;
  long timezoneOffset = 0;
  if (!skey::parseStrictUint32(std::string(server.arg("t").c_str()), utcTs, 1600000001UL, 4102444799UL) ||
      !skey::parseStrictInt(std::string(server.arg("tz").c_str()), timezoneOffset, -720, 840)) {
    server.send(400, "text/plain", "Bad Request");
    return;
  }
  if (!setRtcUtcEpoch(utcTs)) {
    server.send(500, "text/plain", "RTC Write Failed");
    return;
  }
  unsigned long nowMs = millis();
  bool lockDirty = false;
  uint32_t pinRem = remainingLockSeconds(pinLockUntil, nowMs);
  if (pinRem > 0) {
    pinLockEndEpoch = skey::computeLockEndEpoch(utcTs, pinRem);
    lockDirty = true;
  }
  uint32_t rcRem = remainingLockSeconds(rcLockUntil, nowMs);
  if (rcRem > 0) {
    rcLockEndEpoch = skey::computeLockEndEpoch(utcTs, rcRem);
    lockDirty = true;
  }
  if (lockDirty && !saveFailCounts()) {
    server.send(500, "text/plain", "Lock Save Failed");
    return;
  }
  bool cfgChanged = (!cfg.timeSyncedUtc || cfg.timezoneOffsetMinutes != (int16_t)timezoneOffset);
  if (cfgChanged) {
    bool prevSync = cfg.timeSyncedUtc;
    int16_t prevTz = cfg.timezoneOffsetMinutes;
    cfg.timeSyncedUtc = true;
    cfg.timezoneOffsetMinutes = (int16_t)timezoneOffset;
    if (!saveConfig()) {
      cfg.timeSyncedUtc = prevSync;
      cfg.timezoneOffsetMinutes = prevTz;
      server.send(500, "text/plain", "Config Save Failed");
      return;
    }
  }
  markOledDirty();
  server.send(200, "text/plain", "OK");
}

void handleWebDel() {
  sendNoCacheHeaders();
  if (!checkCsrf()) { server.send(403, "text/plain", "Forbidden"); return; }
  touchWebActivity();
  int idx = -1;
  if (!parseAccountIdArg(idx)) {
    server.sendHeader("Location", "/manage?err=idx", true);
    server.send(302, "text/plain", "");
    return;
  }
  Account removed = accounts[idx];
  int prevAccIdx = currentAccIdx;
  accounts.erase(accounts.begin() + idx);
  if (currentAccIdx >= (int)accounts.size()) {
    currentAccIdx = max(0, (int)accounts.size() - 1);
  }
  if (!saveAccounts()) {
    accounts.insert(accounts.begin() + idx, removed);
    currentAccIdx = prevAccIdx;
    server.sendHeader("Location", "/manage?err=save", true);
    server.send(302, "text/plain", "");
    return;
  }
  markOledDirty();
  server.sendHeader("Location", "/manage", true);
  server.send(302, "text/plain", "");
}

void handleWebEdit() {
  sendNoCacheHeaders();
  if (!checkSession()) {
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
    return;
  }
  touchWebActivity();
  int idx = -1;
  if (!parseAccountIdArg(idx)) {
    server.sendHeader("Location", "/manage?err=idx", true);
    server.send(302, "text/plain", "");
    return;
  }
  Account& a = accounts[idx];
  String csrf = getCsrfToken();
  bool hasTotp = !a.sc.isEmpty();
  bool hasPass = !a.pw.isEmpty();
  String decLb = decrypt(a.lb);
  String decUn = decrypt(a.un);
  String escLb = escHtml(decLb);
  String escUn = escHtml(decUn);
  zeroString(decLb);
  zeroString(decUn);

  String h = htmlHead("編輯帳號");
  h += "<div class='hdr'><h2>編輯帳號</h2><a href='/manage'><button type='button' class='btn-sm'>&#8592; 返回</button></a></div>"
       "<div class='card'><form action='/update' method='POST'>"
       "<input type='hidden' name='_csrf' value='" + csrf + "'>"
       "<input type='hidden' name='id' value='" + String(a.id) + "'>"
       "<div class='sub'>標籤名稱</div><input name='l' value='" + escLb + "' required maxlength='32'>"
       "<div class='between'><span class='sub'>TOTP（" + String(hasTotp ? "已設定" : "未設定") + "）</span>";
  if (hasTotp) {
    h += "<button type='button' id='btn_sc' class='btn-sm' onclick=\"toggleReveal('sc')\">顯示</button>";
  }
  h += "</div>";
  if (hasTotp) h += "<div id='rev_sc' class='rev-box'></div>";
  h += "<input name='s' value='' maxlength='208' placeholder='留空保留目前密鑰'>"
       "<label class='chk-row'><input type='checkbox' name='clear_s' value='1'> 清除既有 TOTP 密鑰</label>"
       "<div class='sub'>帳號 / Username</div><input name='u' value='" + escUn + "' maxlength='64'>"
       "<div class='between'><span class='sub'>密碼（" + String(hasPass ? "已設定" : "未設定") + "）</span>"
       "<span class='row' style='gap:4px'>"
       "<button type='button' class='btn-sm' onclick=\"genPw('editPw')\">隨機產生</button>";
  if (hasPass) {
    h += "<button type='button' id='btn_pw' class='btn-sm' onclick=\"toggleReveal('pw')\">顯示</button>";
  }
  h += "</span></div>";
  if (hasPass) h += "<div id='rev_pw' class='rev-box'></div>";
  h += "<input id='editPw' name='p' type='password' value='' maxlength='64' placeholder='留空保留目前密碼'>"
       "<label class='chk-row'><input type='checkbox' name='clear_p' value='1'> 清除既有密碼</label>"
       "<button type='submit' class='btn-ok btn-full'>&#10003; 儲存變更</button>"
       "</form></div>"
       "<script>"
       "function genPw(id){var cs='abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_';"
       "if(!window.crypto||!crypto.getRandomValues){sToast('此環境不支援安全亂數','#9f1239');return;}"
       "var lim=0x100000000-(0x100000000%cs.length);var a=new Uint32Array(16);var s='';"
       "while(s.length<16){crypto.getRandomValues(a);for(var i=0;i<a.length&&s.length<16;i++){if(a[i]<lim)s+=cs[a[i]%cs.length];}}"
       "var el=document.getElementById(id);el.type='text';el.value=s;sToast('已產生 16 碼強密碼','#166534');}";
  if (hasTotp || hasPass) {
    h += "var _revTimers={};"
         "function hideReveal(f){"
         "  if(_revTimers[f]){clearInterval(_revTimers[f]);_revTimers[f]=0;}"
         "  var b=document.getElementById('rev_'+f);var btn=document.getElementById('btn_'+f);"
         "  if(b){b.textContent='';b.style.display='none';}"
         "  if(btn){btn.textContent='顯示';btn.disabled=false;}}"
         "function toggleReveal(f){"
         "  var b=document.getElementById('rev_'+f);var btn=document.getElementById('btn_'+f);"
         "  if(!b||!btn)return;"
         "  if(b.style.display==='block'){hideReveal(f);return;}"
         "  btn.disabled=true;btn.textContent='...';"
         "  fetch('/reveal',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},"
         "    body:'id=" + String(a.id) + "&f='+encodeURIComponent(f)+'&_csrf=" + csrf + "'})"
         "  .then(function(r){if(r.status===403){location.href='/';return null;}return r.json();})"
         "  .then(function(d){"
         "    btn.disabled=false;if(!d)return;"
         "    if(d.ok){"
         "      b.innerHTML='';var sp=document.createElement('span');sp.textContent=d.val;"
         "      var cp=document.createElement('button');cp.type='button';cp.className='btn-sm';cp.style.marginLeft='8px';cp.textContent='複製';"
         "      cp.onclick=function(){if(navigator.clipboard)navigator.clipboard.writeText(d.val);sToast('已複製','#166534');};"
         "      b.appendChild(sp);b.appendChild(cp);b.style.display='block';"
         "      var rem=15;btn.textContent='隱藏('+rem+'s)';"
         "      if(_revTimers[f])clearInterval(_revTimers[f]);"
         "      _revTimers[f]=setInterval(function(){rem--;if(rem<=0)hideReveal(f);else btn.textContent='隱藏('+rem+'s)';},1000);"
         "    }else{btn.textContent='顯示';sToast('讀取失敗','#9f1239');}})"
         "  .catch(function(){btn.disabled=false;btn.textContent='顯示';sToast('讀取錯誤','#9f1239');});}"
         "window.addEventListener('pagehide',function(){hideReveal('pw');hideReveal('sc');});";
  }
  h += "</script></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebReveal() {
  sendNoCacheHeaders();
  if (!checkCsrf()) {
    server.send(403, "application/json", "{\"ok\":false}");
    return;
  }
  touchWebActivity();
  int idx = -1;
  if (!parseAccountIdArg(idx)) {
    server.send(404, "application/json", "{\"ok\":false}");
    return;
  }
  String field = server.arg("f");
  if (field != "pw" && field != "sc") {
    server.send(400, "application/json", "{\"ok\":false}");
    return;
  }
  String val = (field == "pw") ? decrypt(accounts[idx].pw) : decrypt(accounts[idx].sc);
  ScopedStringWipe wipeVal{val};

  JsonDocument doc(WipingJsonAllocator::instance());
  doc["ok"] = true;
  doc["val"] = val;
  String body;
  ScopedStringWipe wipeBody{body};
  serializeJson(doc, body);
  server.send(200, "application/json", body);
}

void handleWebUpdate() {
  sendNoCacheHeaders();
  if (!checkCsrf()) { server.send(403, "text/plain", "Forbidden"); return; }
  touchWebActivity();
  int idx = -1;
  if (!parseAccountIdArg(idx)) {
    server.sendHeader("Location", "/manage?err=idx", true);
    server.send(302, "text/plain", "");
    return;
  }

  String label = server.arg("l");
  String user = server.arg("u");
  String pass = server.arg("p");
  String rawSec = server.arg("s");
  ScopedStringWipe wipeUser{user};
  ScopedStringWipe wipePass{pass};
  ScopedStringWipe wipeRawSec{rawSec};

  label.trim();
  if (!skey::validateLabelUtf8(std::string(label.c_str()), 32, 96)) {
    server.sendHeader("Location", "/manage?err=label", true);
    server.send(302, "text/plain", "");
    return;
  }
  if (user.length() > 64 || pass.length() > 64) {
    server.sendHeader("Location", "/manage?err=len", true);
    server.send(302, "text/plain", "");
    return;
  }
  if (!skey::isPrintableAscii(std::string(user.c_str())) ||
      !skey::isPrintableAscii(std::string(pass.c_str()))) {
    server.sendHeader("Location", "/manage?err=ascii", true);
    server.send(302, "text/plain", "");
    return;
  }

  bool clearSec  = (server.arg("clear_s") == "1");
  bool clearPass = (server.arg("clear_p") == "1");
  if (!clearSec && !rawSec.isEmpty()) {
    if (rawSec.length() > skey::MAX_TOTP_SECRET_INPUT_LEN || !isValidTotpSecret(rawSec)) {
      server.sendHeader("Location", "/manage?err=totp", true);
      server.send(302, "text/plain", "");
      return;
    }
  }

  String newLb = encrypt(label);
  String newUn = user.isEmpty() ? "" : encrypt(user);
  String newSc = accounts[idx].sc;
  bool scShouldBeNonEmpty = false;
  if (clearSec) {
    newSc = "";
  } else if (!rawSec.isEmpty()) {
    String normSec = normalizeTotpSecret(rawSec);
    ScopedStringWipe wipeNormSec{normSec};
    if (!normSec.isEmpty()) {
      newSc = encrypt(normSec);
      scShouldBeNonEmpty = true;
    }
  }
  String newPw = accounts[idx].pw;
  bool pwShouldBeNonEmpty = false;
  if (clearPass) {
    newPw = "";
  } else if (!pass.isEmpty()) {
    newPw = encrypt(pass);
    pwShouldBeNonEmpty = true;
  }

  if (newLb.isEmpty() ||
      (!user.isEmpty() && newUn.isEmpty()) ||
      (scShouldBeNonEmpty && newSc.isEmpty()) ||
      (pwShouldBeNonEmpty && newPw.isEmpty())) {
    server.sendHeader("Location", "/manage?err=save", true);
    server.send(302, "text/plain", "");
    return;
  }

  Account backup = accounts[idx];
  accounts[idx] = {backup.id, newLb, newSc, newUn, newPw};
  if (!saveAccounts()) {
    accounts[idx] = backup;
    server.sendHeader("Location", "/manage?err=save", true);
    server.send(302, "text/plain", "");
    return;
  }
  markOledDirty();
  server.sendHeader("Location", "/manage", true);
  server.send(302, "text/plain", "");
}

void handleWebAdd() {
  sendNoCacheHeaders();
  if (!checkCsrf()) { server.send(403, "text/plain", "Forbidden"); return; }
  touchWebActivity();
  if ((int)accounts.size() >= MAX_ACCOUNTS) {
    server.sendHeader("Location", "/manage?err=full", true);
    server.send(302, "text/plain", "");
    return;
  }

  String label = server.arg("l");
  String user = server.arg("u");
  String pass = server.arg("p");
  String rawSec = server.arg("s");
  ScopedStringWipe wipeUser{user};
  ScopedStringWipe wipePass{pass};
  ScopedStringWipe wipeRawSec{rawSec};

  label.trim();
  if (!skey::validateLabelUtf8(std::string(label.c_str()), 32, 96)) {
    server.sendHeader("Location", "/manage?err=label", true);
    server.send(302, "text/plain", "");
    return;
  }
  if (user.length() > 64 || pass.length() > 64) {
    server.sendHeader("Location", "/manage?err=len", true);
    server.send(302, "text/plain", "");
    return;
  }
  if (!skey::isPrintableAscii(std::string(user.c_str())) ||
      !skey::isPrintableAscii(std::string(pass.c_str()))) {
    server.sendHeader("Location", "/manage?err=ascii", true);
    server.send(302, "text/plain", "");
    return;
  }
  if (rawSec.length() > skey::MAX_TOTP_SECRET_INPUT_LEN || !isValidTotpSecret(rawSec)) {
    server.sendHeader("Location", "/manage?err=totp", true);
    server.send(302, "text/plain", "");
    return;
  }

  String secret = normalizeTotpSecret(rawSec);
  ScopedStringWipe wipeSecret{secret};
  String encLb = encrypt(label);
  String encSc = secret.isEmpty() ? "" : encrypt(secret);
  String encUn = user.isEmpty() ? "" : encrypt(user);
  String encPw = pass.isEmpty() ? "" : encrypt(pass);
  bool encFailed = encLb.isEmpty() ||
                   (!secret.isEmpty() && encSc.isEmpty()) ||
                   (!user.isEmpty() && encUn.isEmpty()) ||
                   (!pass.isEmpty() && encPw.isEmpty());

  if (encFailed) {
    server.sendHeader("Location", "/manage?err=save", true);
    server.send(302, "text/plain", "");
    return;
  }
  accounts.push_back({allocateAccountId(), encLb, encSc, encUn, encPw});
  if (!saveAccounts()) {
    accounts.pop_back();
    server.sendHeader("Location", "/manage?err=save", true);
    server.send(302, "text/plain", "");
    return;
  }
  markOledDirty();
  server.sendHeader("Location", "/manage", true);
  server.send(302, "text/plain", "");
}

void handleWebChangePin() {
  sendNoCacheHeaders();
  if (!checkSession()) {
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
    return;
  }
  touchWebActivity();
  String csrf = getCsrfToken();
  String step = server.arg("step");
  if (step.isEmpty()) step = "1";

  String h = htmlHead("Change PIN");
  if (step == "1") {
    h += "<h2>Change PIN</h2><hr><div class='card'>"
         "<p style='color:var(--sub);'>Enter current PIN</p>";
    h += pinInputWidget("op", "opd", "submitStep1()");
    h += "<div class='msg-error' id='errMsg'></div>"
         "<script>"
         "function submitStep1(){"
         "var op=document.getElementById('op').value.toUpperCase();"
         "var err=document.getElementById('errMsg');"
         "err.innerText='';"
         "if(op.length!==4){err.innerText='Enter 4 chars';return;}"
         "fetch('/verifyoldpin',{method:'POST',"
         "  headers:{'Content-Type':'application/x-www-form-urlencoded'},"
         "  body:'pin='+encodeURIComponent(op)+'&_csrf=" + csrf + "'})"
         ".then(r=>r.json()).then(d=>{"
         "  if(d.ok){location.href='/changepin?step=2';}"
         "  else{_p_op=[];_upd_op();"
         "    if(d.perm){sToast('Device permanently locked!',false);setTimeout(function(){location.href='/';},900);}"
         "    else if(d.locked){sToast('PIN locked for '+(d.retryAfter||60)+'s.',false);setTimeout(function(){location.href='/';},900);}"
         "    else{err.innerText='Wrong PIN ('+d.remain+' left)';}}})"
         ".catch(()=>{err.innerText='Connection error';});}"
         "</script>"
         "</div><a href='/manage'>&#8592; Back</a></body></html>";
  } else {
    if (!hasActivePinChangeSession()) {
      server.sendHeader("Location", "/changepin", true);
      server.send(302, "text/plain", "");
      return;
    }
    h += "<h2>Change PIN</h2><hr><div class='card'>"
         "<div id='step2Box'>"
         "<p style='color:var(--sub);'>Enter new PIN</p>";
    h += pinInputWidget("np", "npd", "submitNewPin()");
    h += "<div class='msg-error' id='errMsg2'></div>"
         "</div>"
         "<div id='step3Box' style='display:none;'>"
         "<p style='color:var(--sub);'>Confirm new PIN</p>";
    h += pinInputWidget("cp", "cpd", "submitConfirmPin()");
    h += "<div class='msg-error' id='errMsg3'></div>"
         "<div style='text-align:center;margin-top:8px;'>"
         "<button type='button' class='btn-blue' onclick='backToNew()'>&#8592; Re-enter new PIN</button>"
         "</div></div>"
         "<script>"
         "var _newPinMem='';"
         "function submitNewPin(){"
         "  var np=document.getElementById('np').value.toUpperCase();"
         "  if(np.length!==4){document.getElementById('errMsg2').innerText='Enter 4 chars';return;}"
         "  _newPinMem=np;"
         "  _p_np=[];_upd_np();"
         "  document.getElementById('errMsg2').innerText='';"
         "  document.getElementById('errMsg3').innerText='';"
         "  document.getElementById('step2Box').style.display='none';"
         "  document.getElementById('step3Box').style.display='block';}"
         "function backToNew(){"
         "  _newPinMem='';_p_cp=[];_upd_cp();"
         "  document.getElementById('step3Box').style.display='none';"
         "  document.getElementById('step2Box').style.display='block';}"
         "function submitConfirmPin(){"
         "  var cp=document.getElementById('cp').value.toUpperCase();"
         "  var err=document.getElementById('errMsg3');"
         "  if(cp.length!==4){err.innerText='Enter 4 chars';return;}"
         "  if(_newPinMem!==cp){"
         "    err.innerText='PINs do not match. Try again.';"
         "    _p_cp=[];_upd_cp();return;}"
         "  fetch('/updatepin',{method:'POST',"
         "    headers:{'Content-Type':'application/x-www-form-urlencoded'},"
         "    body:'np='+encodeURIComponent(_newPinMem)+'&cp='+encodeURIComponent(cp)+'&_csrf=" + csrf + "'})"
         "  .then(r=>r.json()).then(d=>{"
         "    if(d.ok){_newPinMem='';sToast('PIN updated!',true);setTimeout(function(){location.href='/manage';},700);}"
         "    else if(d.err==='session'){sToast('Session expired',false);setTimeout(function(){location.href='/changepin';},700);}"
         "    else if(d.err==='csrf'){sToast('Session expired',false);setTimeout(function(){location.href='/';},700);}"
         "    else if(d.err==='save'){err.innerText='Failed to save new PIN. Please try again.';_p_cp=[];_upd_cp();}"
         "    else{err.innerText='Invalid chars. Use 1/2/3/A/B/C';_p_cp=[];_upd_cp();}})"
         "  .catch(()=>{err.innerText='Connection error';});}"
         "</script>"
         "</div><a href='/manage'>&#8592; Back</a></body></html>";
  }
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebVerifyOldPin() {
  sendNoCacheHeaders();
  if (!checkCsrf()) {
    server.send(403, "application/json", "{\"ok\":false,\"err\":\"csrf\"}");
    return;
  }
  touchWebActivity();
  unsigned long now = millis();
  if (pinLocked) {
    invalidateWebSession();
    server.send(429, "application/json",
                "{\"ok\":false,\"locked\":true,\"perm\":true,\"retryAfter\":0,\"remain\":0}");
    return;
  }
  uint32_t activeRetry = remainingLockSeconds(pinLockUntil, now);
  if (activeRetry > 0) {
    int remain = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
    invalidateWebSession();
    char buf[112];
    snprintf(buf, sizeof(buf),
             "{\"ok\":false,\"locked\":true,\"perm\":false,\"retryAfter\":%lu,\"remain\":%d}",
             (unsigned long)activeRetry, remain);
    server.send(429, "application/json", buf);
    return;
  }

  String oldPin = server.arg("pin");
  ScopedStringWipe wipeOldPin{oldPin};
  if (verifyPinString(oldPin)) {
    notePinSuccess();
    strncpy(pinChangeSession, webSessionToken, 32);
    pinChangeSession[32] = '\0';
    pinChangeSessExpiry = nonZeroMs(millis() + PIN_CHANGE_SESS_MS);
    server.send(200, "application/json", "{\"ok\":true}");
  } else {
    notePinFailure();
    uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
    bool lockedNow = pinLocked || (retryAfter > 0);
    int remain = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
    if (lockedNow) invalidateWebSession();
    char buf[112];
    snprintf(buf, sizeof(buf),
             "{\"ok\":false,\"locked\":%s,\"perm\":%s,\"retryAfter\":%lu,\"remain\":%d}",
             lockedNow ? "true" : "false",
             pinLocked ? "true" : "false",
             (unsigned long)retryAfter, remain);
    server.send(lockedNow ? 429 : 200, "application/json", buf);
  }
}

static void invalidateWebUsbSession();

void handleWebUpdatePin() {
  sendNoCacheHeaders();
  if (!checkCsrf()) {
    server.send(403, "application/json", "{\"ok\":false,\"err\":\"csrf\"}");
    return;
  }
  touchWebActivity();
  if (!hasActivePinChangeSession()) {
    server.send(403, "application/json", "{\"ok\":false,\"err\":\"session\"}");
    return;
  }

  String np = server.arg("np");
  ScopedStringWipe wipeNp{np};
  np.toUpperCase();
  String cp = server.arg("cp");
  ScopedStringWipe wipeCp{cp};
  cp.toUpperCase();
  bool valid = (np.length() == PIN_LEN && np == cp);
  if (valid) {
    for (int i = 0; i < PIN_LEN; i++) {
      if (!isPinChar((uint8_t)np[i])) { valid = false; break; }
    }
  }
  if (!valid) {
    server.send(400, "application/json", "{\"ok\":false,\"err\":\"invalid\"}");
    return;
  }

  if (!commitNewPin(np.c_str(), false)) {
    server.send(500, "application/json", "{\"ok\":false,\"err\":\"save\"}");
    return;
  }
  generateSessionToken();
  invalidateWebUsbSession();
  server.sendHeader("Set-Cookie",
    String("sk=") + webSessionToken + "; Path=/; HttpOnly; SameSite=Strict");
  server.send(200, "application/json", "{\"ok\":true}");
}

void handleWebMoveUp() {
  sendNoCacheHeaders();
  if (!checkCsrf()) { server.send(403, "text/plain", "Forbidden"); return; }
  touchWebActivity();
  int idx = -1;
  if (!parseAccountIdArg(idx) || idx == 0) {
    server.send(400, "text/plain", "Bad Request");
    return;
  }
  int prevAccIdx = currentAccIdx;
  std::swap(accounts[idx], accounts[idx - 1]);
  if (currentAccIdx == idx) currentAccIdx = idx - 1;
  else if (currentAccIdx == idx - 1) currentAccIdx = idx;
  if (!saveAccounts()) {
    std::swap(accounts[idx], accounts[idx - 1]);
    currentAccIdx = prevAccIdx;
    server.send(500, "text/plain", "Save Failed");
    return;
  }
  markOledDirty();
  server.send(200, "text/plain", "OK");
}

void handleWebMoveDown() {
  sendNoCacheHeaders();
  if (!checkCsrf()) { server.send(403, "text/plain", "Forbidden"); return; }
  touchWebActivity();
  int idx = -1;
  if (!parseAccountIdArg(idx) || idx >= (int)accounts.size() - 1) {
    server.send(400, "text/plain", "Bad Request");
    return;
  }
  int prevAccIdx = currentAccIdx;
  std::swap(accounts[idx], accounts[idx + 1]);
  if (currentAccIdx == idx) currentAccIdx = idx + 1;
  else if (currentAccIdx == idx + 1) currentAccIdx = idx;
  if (!saveAccounts()) {
    std::swap(accounts[idx], accounts[idx + 1]);
    currentAccIdx = prevAccIdx;
    server.send(500, "text/plain", "Save Failed");
    return;
  }
  markOledDirty();
  server.send(200, "text/plain", "OK");
}

void handleWebApPw() {
  sendNoCacheHeaders();
  if (!checkCsrf()) { server.send(403, "text/plain", "Forbidden"); return; }
  touchWebActivity();
  String mode = server.arg("mode");
  if (mode == "rand") {
    if (!clearFixedWifiPassword()) {
      server.sendHeader("Location", "/manage?err=save", true);
    } else {
      server.sendHeader("Location", "/manage?msg=ap_saved", true);
    }
    server.send(302, "text/plain", "");
    return;
  }
  if (mode != "fix") {
    server.sendHeader("Location", "/manage?err=ap_pw", true);
    server.send(302, "text/plain", "");
    return;
  }
  String pw = server.arg("pw");
  ScopedStringWipe wp{pw};
  if (pw.isEmpty()) {
    char savedPw[sizeof(wifiPassword)];
    memcpy(savedPw, wifiPassword, sizeof(savedPw));
    generateWifiPassword();
    pw = String(wifiPassword);
    memcpy(wifiPassword, savedPw, sizeof(wifiPassword));
    skey::secureZero(savedPw, sizeof(savedPw));
  }
  if (!validateApWifiPassword(pw)) {
    server.sendHeader("Location", "/manage?err=ap_pw", true);
  } else if (!setFixedWifiPassword(pw)) {
    server.sendHeader("Location", "/manage?err=save", true);
  } else {
    server.sendHeader("Location", "/manage?msg=ap_saved", true);
  }
  server.send(302, "text/plain", "");
}

void initWebServerRoutes() {
  const char* hdrs[] = {"Cookie"};
  server.collectHeaders(hdrs, 1);
  server.on("/",             handleWebRoot);
  server.on("/auth",         HTTP_POST, handleWebAuth);
  server.on("/manage",       handleWebManage);
  server.on("/logout",       HTTP_POST, handleWebLogout);
  server.on("/set_time",     HTTP_POST, handleWebSetTime);
  server.on("/del",          HTTP_POST, handleWebDel);
  server.on("/moveup",       HTTP_POST, handleWebMoveUp);
  server.on("/movedown",     HTTP_POST, handleWebMoveDown);
  server.on("/edit",         handleWebEdit);
  server.on("/reveal",       HTTP_POST, handleWebReveal);
  server.on("/update",       HTTP_POST, handleWebUpdate);
  server.on("/add",          HTTP_POST, handleWebAdd);
  server.on("/appw",         HTTP_POST, handleWebApPw);
  server.on("/changepin",    handleWebChangePin);
  server.on("/verifyoldpin", HTTP_POST, handleWebVerifyOldPin);
  server.on("/updatepin",    HTTP_POST, handleWebUpdatePin);
  server.onNotFound([]() {
    sendNoCacheHeaders();
    server.sendHeader("Location", "/", true);
    server.send(302, "text/plain", "");
  });
}

void startWebServer() {
  if (webServerRunning) return;
  setFidoPromptAllowed(false);
  if (skeyBleKbdIsRunning()) {
    skeyBleKbdStop(); // 與 Wi-Fi AP 互斥釋放 RAM 與射頻
  }
  if (cfg.apFixedMode) {
    String decPw = cfg.apFixedPwEnc[0] ? decrypt(String(cfg.apFixedPwEnc)) : String("");
    ScopedStringWipe wp{decPw};
    if (!validateApWifiPassword(decPw)) {
      generateWifiPassword();
      String genPw(wifiPassword);
      ScopedStringWipe wg{genPw};
      setFixedWifiPassword(genPw);
    } else {
      strncpy(wifiPassword, decPw.c_str(), sizeof(wifiPassword) - 1);
      wifiPassword[sizeof(wifiPassword) - 1] = '\0';
    }
  } else {
    generateWifiPassword();
  }
  configPage = 0;
  lastDrawnConfigPage = -1;
  WiFi.mode(WIFI_AP);
  WiFi.softAP("SKey-Admin", wifiPassword, 1, 0, 1);
  dnsServer.start(53, "*", WiFi.softAPIP());
  server.begin();
  webServerRunning = true;
  touchWebActivity();
  markOledDirty();
}

void stopWebServer() {
  invalidateWebSession();
  if (webServerRunning) {
    server.stop();
    dnsServer.stop();
    WiFi.softAPdisconnect(true);
    WiFi.mode(WIFI_OFF);
    webServerRunning = false;
  }
  skey::secureZero(wifiPassword, sizeof(wifiPassword));
  if (canRunBleKbd()) {
    skeyBleKbdStart();
  }
}

// ============================================================
// 12B. WebUSB PC 管理 RPC（NDJSON，與 Wi-Fi AP 共用 PIN 鎖定與 Vault 驗證）
// ============================================================
static constexpr unsigned long WEBUSB_EXPORT_WINDOW_MS  = 60000UL;
static constexpr unsigned long WEBUSB_EXPORT_ABS_MS     = 5UL * 60UL * 1000UL;
static constexpr unsigned long WEBUSB_RESTORE_WINDOW_MS = 60000UL;
static constexpr unsigned long WEBUSB_RESTORE_ABS_MS    = 5UL * 60UL * 1000UL;
static char                 webUsbToken[33]        = {0};
static bool                 webUsbSessValid        = false;
static unsigned long        webUsbSessExpiry       = 0;
static unsigned long        webUsbSessAbsExpiry    = 0;
static bool                 webUsbExportValid      = false;
static unsigned long        webUsbExportExpiry     = 0;
static unsigned long        webUsbExportAbsExpiry  = 0;
static bool                 webUsbExportFidoOk     = false;
static bool                 webUsbRestoreActive    = false;
static bool                 webUsbRestoreAccounts  = false;
static unsigned long        webUsbRestoreExpiry    = 0;
static unsigned long        webUsbRestoreAbsExpiry = 0;
static uint8_t              webUsbRestoreSeed[32] = {0};
static uint8_t              webUsbRestoreCredIds[Esp32FidoStore::MAX_RK_SLOTS][32] = {{0}};
static size_t               webUsbRestoreRkCount  = 0;
static std::vector<Account> webUsbRestoreAccStage;

static bool hexToBytes(const char* hex, uint8_t* out, size_t expectedBytes) {
  if (!hex || !out) return false;
  if (strlen(hex) != expectedBytes * 2) return false;
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < expectedBytes; ++i) {
    int hi = nib(hex[i * 2]);
    int lo = nib(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

static void resetWebUsbExportState() {
  webUsbExportValid = false;
  webUsbExportExpiry = 0;
  webUsbExportAbsExpiry = 0;
  webUsbExportFidoOk = false;
}

static bool checkWebUsbExportAuth() {
  if (!webUsbExportValid) return false;
  unsigned long now = millis();
  if (!skey::isTimeActive((uint32_t)webUsbExportExpiry, (uint32_t)now) ||
      !skey::isTimeActive((uint32_t)webUsbExportAbsExpiry, (uint32_t)now)) {
    resetWebUsbExportState();
    return false;
  }
  return true;
}

static void resetWebUsbRestoreState(bool discardFs = true) {
  if (discardFs && webUsbRestoreFido) {
    g_fidoStore.abortRestoreFido();
  }
  webUsbRestoreActive = false;
  webUsbRestoreAccounts = false;
  webUsbRestoreFido = false;
  webUsbRestoreExpiry = 0;
  webUsbRestoreAbsExpiry = 0;
  webUsbRestoreRkCount = 0;
  webUsbRestoreAccStage.clear();
  skey::secureZero(webUsbRestoreSeed, sizeof(webUsbRestoreSeed));
  skey::secureZero(webUsbRestoreCredIds, sizeof(webUsbRestoreCredIds));
}

static void invalidateWebUsbSession() {
  webUsbSessValid = false;
  webUsbSessExpiry = 0;
  webUsbSessAbsExpiry = 0;
  skey::secureZero(webUsbToken, sizeof(webUsbToken));
  resetWebUsbExportState();
  resetWebUsbRestoreState();
}

static bool checkWebUsbSession(const char* tok, bool touch = true) {
  if (!cfg.isInitialized || pinLocked || rcWipePending || isLockActive(pinLockUntil, millis())) return false;
  if (!webUsbSessValid || !tok) return false;
  unsigned long now = millis();
  if (!skey::isTimeActive((uint32_t)webUsbSessExpiry, (uint32_t)now) ||
      !skey::isTimeActive((uint32_t)webUsbSessAbsExpiry, (uint32_t)now)) {
    invalidateWebUsbSession();
    return false;
  }
  size_t expectedLen = strlen(webUsbToken);
  if (expectedLen == 0) return false;
  bool ok = skey::ctEqualBytes(tok, strlen(tok), webUsbToken, expectedLen);
  if (ok && touch) webUsbSessExpiry = nonZeroMs(now + WEB_SESSION_MS);
  return ok;
}

static bool promptPhysicalConfirm(const char* title, const char* line1,
                                  const char* line2, uint32_t timeoutMs,
                                  bool forWebUsb) {
  if (!cfg.isInitialized || pinLocked || rcWipePending) {
    return false;
  }
  if (forWebUsb) {
    if (webServerRunning || currentMode != MODE_BROWSE) return false;
  } else {
    if (!webServerRunning || (currentMode != MODE_CONFIG && currentMode != MODE_WEB_CONNECTED)) {
      return false;
    }
  }

  auto keepAlive = [&]() {
    return forWebUsb ? (skeyWebUsbIsMounted() && !webUsbResetPending)
                     : webServerRunning;
  };

  portENTER_CRITICAL(&g_fidoPromptMux);
  if (g_fidoPromptState.active || g_webUsbPromptActive.load()) {
    portEXIT_CRITICAL(&g_fidoPromptMux);
    return false;
  }
  g_webUsbPromptActive = true;
  portEXIT_CRITICAL(&g_fidoPromptMux);
  recordActivity();
  wakeOled();
  feedback(80, 0x00AAFF);

  auto drawFrame = [&](int remSec) {
    u8g2.clearBuffer();
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(2, 10, title ? title : "CONFIRM?");
    char tbuf[16];
    snprintf(tbuf, sizeof(tbuf), "%2ds", remSec);
    int tw = u8g2.getStrWidth(tbuf);
    u8g2.drawStr(126 - tw, 10, tbuf);
    u8g2.drawHLine(0, 13, 128);

    if (line1 && line1[0] != '\0') {
      u8g2.setFont(u8g2_font_6x10_tf);
      int w1 = u8g2.getStrWidth(line1);
      u8g2.drawStr((w1 < 126) ? (128 - w1) / 2 : 1, 29, line1);
    }
    if (line2 && line2[0] != '\0') {
      u8g2.setFont(u8g2_font_5x7_tf);
      int w2 = u8g2.getStrWidth(line2);
      u8g2.drawStr((w2 < 126) ? (128 - w2) / 2 : 1, 44, line2);
    }
    u8g2.drawHLine(0, 54, 128);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(10, 63, "K3:Confirm  K4:Deny");
    u8g2.sendBuffer();
  };

  unsigned long entryMs = millis();
  int lastSec = -1;
  bool approved = false;

  int initSec = static_cast<int>((timeoutMs + 999UL) / 1000UL);
  drawFrame(initSec);
  lastSec = initSec;

  // 若進入提示前已有按鍵壓住，先等全部放開避免誤確認
  while (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW ||
         digitalRead(PIN_K3) == LOW || digitalRead(PIN_K4) == LOW) {
    unsigned long elapsed = millis() - entryMs;
    if (!keepAlive() || elapsed >= timeoutMs) {
      portENTER_CRITICAL(&g_fidoPromptMux);
      g_webUsbPromptActive = false;
      portEXIT_CRITICAL(&g_fidoPromptMux);
      lastDrawnMode = -1;
      markOledDirty();
      recordActivity();
      return false;
    }
    int remSec = static_cast<int>((timeoutMs - elapsed + 999UL) / 1000UL);
    if (remSec != lastSec) {
      lastSec = remSec;
      drawFrame(remSec);
    }
    delay(15);
  }

  unsigned long promptStartMs = millis();
  bool waitRelease = false;
  while ((unsigned long)(millis() - entryMs) < timeoutMs) {
    if (!keepAlive()) break;
    bool anyDown = (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW ||
                    digitalRead(PIN_K3) == LOW || digitalRead(PIN_K4) == LOW);
    if (waitRelease) {
      if (!anyDown) waitRelease = false;
    } else if ((unsigned long)(millis() - promptStartMs) < 350UL) {
      if (digitalRead(PIN_K4) == LOW) {
        while (digitalRead(PIN_K4) == LOW) delay(10);
        delay(20);
        approved = false;
        feedback(80, 0xFF0000);
        break;
      }
      if (anyDown) waitRelease = true;
    } else {
      ButtonEvt e = getButton();
      if (e.val == '3' || e.val == 'C') {
        approved = true;
        feedback(80, 0x00FF00);
        break;
      }
      if (e.val == KEY_VAL_DEL || e.val == KEY_VAL_BACK) {
        approved = false;
        feedback(80, 0xFF0000);
        break;
      }
    }
    unsigned long elapsed = millis() - entryMs;
    if (elapsed >= timeoutMs) break;
    int remSec = static_cast<int>((timeoutMs - elapsed + 999UL) / 1000UL);
    if (remSec != lastSec) {
      lastSec = remSec;
      drawFrame(remSec);
    }
    delay(15);
  }

  portENTER_CRITICAL(&g_fidoPromptMux);
  g_webUsbPromptActive = false;
  portEXIT_CRITICAL(&g_fidoPromptMux);
  lastDrawnMode = -1;
  markOledDirty();
  recordActivity();
  return approved;
}

static bool promptWebUsbPhysicalConfirm(const char* title, const char* line1,
                                        const char* line2, uint32_t timeoutMs = 30000) {
  return promptPhysicalConfirm(title, line1, line2, timeoutMs, true);
}

static void sendWebUsbJson(JsonDocument& doc) {
  String out;
  ScopedStringWipe wipeOut{out};
  serializeJson(doc, out);
  skeyWebUsbSendLine(out.c_str(), out.length());
}

static int findAccountIdxById(uint32_t id) {
  if (id == 0) return -1;
  for (size_t i = 0; i < accounts.size(); ++i) {
    if (accounts[i].id == id) return (int)i;
  }
  return -1;
}

static void handleWebUsbLoop() {
  if (webUsbResetPending) {
    webUsbResetPending = false;
    skeyWebUsbResetRx();
    invalidateWebUsbSession();
  }
  if (webUsbRestoreActive) {
    unsigned long restoreNow = millis();
    if (!skey::isTimeActive((uint32_t)webUsbRestoreExpiry, (uint32_t)restoreNow) ||
        !skey::isTimeActive((uint32_t)webUsbRestoreAbsExpiry, (uint32_t)restoreNow)) {
      resetWebUsbRestoreState();
    }
  }
  if (!skeyWebUsbIsMounted()) return;

  static char reqLine[1536];
  if (!skeyWebUsbPollLine(reqLine, sizeof(reqLine))) return;

  JsonDocument req(WipingJsonAllocator::instance());
  DeserializationError err = deserializeJson(req, reqLine);
  skey::secureZero(reqLine, sizeof(reqLine));
  if (err != DeserializationError::Ok || !req.is<JsonObject>()) {
    JsonDocument resp(WipingJsonAllocator::instance());
    resp["ok"] = false; resp["err"] = "json";
    sendWebUsbJson(resp);
    return;
  }

  const char* cmd = req["cmd"] | "";
  const char* tok = req["tok"] | "";
  recordActivity();

  if (strcmp(cmd, "info") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    resp["ok"] = true;
    resp["fw"] = "3.1.0-ble";
    resp["postOk"] = g_cryptoPostPassed;
    resp["usbMode"] = cfg.usbMode;
    resp["webUsbNotify"] = cfg.webUsbNotify;
    resp["apFixed"] = cfg.apFixedMode;
    resp["bleEnabled"] = cfg.bleKbdEnabled;
    resp["bleConnected"] = skeyBleKbdIsConnected();
    resp["bleBonds"] = skeyBleKbdBondCount();
    resp["perm"] = pinLocked;
    uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
    resp["locked"] = pinLocked || (retryAfter > 0);
    resp["retryAfter"] = retryAfter;
    sendWebUsbJson(resp);
    return;
  }

  if (!cfg.isInitialized || rcWipePending) {
    invalidateWebUsbSession();
    JsonDocument resp(WipingJsonAllocator::instance());
    resp["ok"] = false;
    resp["err"] = !cfg.isInitialized ? "init" : "wipe";
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "auth") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    unsigned long now = millis();
    if (pinLocked) {
      invalidateWebUsbSession();
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = true;
      resp["retryAfter"] = 0; resp["remain"] = 0;
      sendWebUsbJson(resp);
      return;
    }
    uint32_t activeRetry = remainingLockSeconds(pinLockUntil, now);
    if (activeRetry > 0) {
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = false;
      resp["retryAfter"] = activeRetry;
      resp["remain"] = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
      sendWebUsbJson(resp);
      return;
    }
    String pin = req["pin"] | "";
    ScopedStringWipe wipePin{pin};
    pin.toUpperCase();
    if (verifyPinString(pin)) {
      notePinSuccess();
      resetWebUsbExportState();
      resetWebUsbRestoreState();
      const char* chars = "abcdefghijklmnopqrstuvwxyz0123456789";
      for (int i = 0; i < 32; ++i) webUsbToken[i] = chars[skey::randomIndex(36, espRngWrap)];
      webUsbToken[32] = '\0';
      unsigned long authNow = millis();
      webUsbSessValid = true;
      webUsbSessExpiry = nonZeroMs(authNow + WEB_SESSION_MS);
      webUsbSessAbsExpiry = nonZeroMs(authNow + WEB_SESSION_ABS_MS);
      resp["ok"] = true;
      resp["tok"] = webUsbToken;
      resp["utc"] = rtcEpochNow();
      resp["tz"] = (int)cfg.timezoneOffsetMinutes;
      resp["synced"] = cfg.timeSyncedUtc;
      feedback(60, 0x00FF00);
    } else {
      notePinFailure();
      uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
      bool lockedNow = pinLocked || (retryAfter > 0);
      if (lockedNow) invalidateWebUsbSession();
      resp["ok"] = false;
      resp["locked"] = lockedNow;
      resp["perm"] = pinLocked;
      resp["retryAfter"] = retryAfter;
      resp["remain"] = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "logout") == 0) {
    if (checkWebUsbSession(tok)) invalidateWebUsbSession();
    JsonDocument resp(WipingJsonAllocator::instance()); resp["ok"] = true;
    sendWebUsbJson(resp);
    return;
  }

  if (!checkWebUsbSession(tok)) {
    JsonDocument resp(WipingJsonAllocator::instance()); resp["ok"] = false; resp["err"] = "auth";
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "set_time") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!req["t"].is<uint32_t>()) {
      resp["ok"] = false; resp["err"] = "time";
    } else {
      uint32_t utcTs = req["t"].as<uint32_t>();
      long tzOff = req["tz"] | 0L;
      if (utcTs < 1600000001UL || utcTs > 4102444799UL || tzOff < -720 || tzOff > 840) {
        resp["ok"] = false; resp["err"] = "time";
      } else if (!setRtcUtcEpoch(utcTs)) {
        resp["ok"] = false; resp["err"] = "rtc";
      } else {
        unsigned long nowMs = millis();
        bool lockDirty = false;
        uint32_t pinRem = remainingLockSeconds(pinLockUntil, nowMs);
        if (pinRem > 0) {
          pinLockEndEpoch = skey::computeLockEndEpoch(utcTs, pinRem);
          lockDirty = true;
        }
        uint32_t rcRem = remainingLockSeconds(rcLockUntil, nowMs);
        if (rcRem > 0) {
          rcLockEndEpoch = skey::computeLockEndEpoch(utcTs, rcRem);
          lockDirty = true;
        }
        bool lockOk = !lockDirty || saveFailCounts();
        bool prevSync = cfg.timeSyncedUtc;
        int16_t prevTz = cfg.timezoneOffsetMinutes;
        bool cfgChanged = (!cfg.timeSyncedUtc || cfg.timezoneOffsetMinutes != (int16_t)tzOff);
        bool cfgOk = true;
        if (lockOk && cfgChanged) {
          cfg.timeSyncedUtc = true;
          cfg.timezoneOffsetMinutes = (int16_t)tzOff;
          cfgOk = saveConfig();
          if (!cfgOk) {
            cfg.timeSyncedUtc = prevSync;
            cfg.timezoneOffsetMinutes = prevTz;
          }
        }
        if (!lockOk || !cfgOk) {
          resp["ok"] = false; resp["err"] = "save";
        } else {
          markOledDirty();
          resp["ok"] = true;
        }
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "list") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    resp["ok"] = true;
    JsonArray arr = resp["accounts"].to<JsonArray>();
    for (const auto& a : accounts) {
      String lb = decrypt(a.lb);
      String un = decrypt(a.un);
      JsonObject o = arr.add<JsonObject>();
      o["id"] = a.id;
      o["lb"] = lb;
      o["un"] = un;
      o["hasTotp"] = !a.sc.isEmpty();
      o["hasPw"] = !a.pw.isEmpty();
      zeroString(lb);
      zeroString(un);
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "reveal") == 0) {
    int idx = findAccountIdxById(req["id"] | (uint32_t)0);
    String field = req["f"] | "";
    JsonDocument resp(WipingJsonAllocator::instance());
    if (idx < 0 || (field != "pw" && field != "sc")) {
      resp["ok"] = false; resp["err"] = "arg";
    } else {
      String val = (field == "pw") ? decrypt(accounts[idx].pw) : decrypt(accounts[idx].sc);
      ScopedStringWipe wipeVal{val};
      resp["ok"] = true;
      resp["val"] = val;
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "add") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if ((int)accounts.size() >= MAX_ACCOUNTS) {
      resp["ok"] = false; resp["err"] = "full";
      sendWebUsbJson(resp); return;
    }
    String label = req["l"] | "";
    String user = req["u"] | "";
    String pass = req["p"] | "";
    String rawSec = req["s"] | "";
    ScopedStringWipe wu{user}, wp{pass}, ws{rawSec};
    label.trim();
    if (!skey::validateLabelUtf8(std::string(label.c_str()), 32, 96)) {
      resp["ok"] = false; resp["err"] = "label";
    } else if (user.length() > 64 || pass.length() > 64) {
      resp["ok"] = false; resp["err"] = "len";
    } else if ((!user.isEmpty() && !skey::isPrintableAscii(std::string(user.c_str()))) ||
               (!pass.isEmpty() && !skey::isPrintableAscii(std::string(pass.c_str())))) {
      resp["ok"] = false; resp["err"] = "ascii";
    } else if (!skey::isValidTotpSecretStr(std::string(rawSec.c_str()))) {
      resp["ok"] = false; resp["err"] = "totp";
    } else {
      std::string normSec = skey::normalizeTotpSecretStr(std::string(rawSec.c_str()));
      skey::ScopedStdStringWipe wn{normSec};
      Account a;
      a.id = allocateAccountId();
      a.lb = encrypt(label);
      a.un = user.isEmpty() ? "" : encrypt(user);
      a.pw = pass.isEmpty() ? "" : encrypt(pass);
      a.sc = normSec.empty() ? "" : encrypt(String(normSec.c_str()));
      if (a.lb.isEmpty() || (!user.isEmpty() && a.un.isEmpty()) ||
          (!pass.isEmpty() && a.pw.isEmpty()) || (!normSec.empty() && a.sc.isEmpty())) {
        resp["ok"] = false; resp["err"] = "save";
        sendWebUsbJson(resp); return;
      }
      accounts.push_back(a);
      bool ok = saveAccounts();
      if (!ok) {
        accounts.pop_back();
        resp["ok"] = false; resp["err"] = "save";
      } else {
        markOledDirty();
        resp["ok"] = true; resp["id"] = a.id;
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "update") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    int idx = findAccountIdxById(req["id"] | (uint32_t)0);
    if (idx < 0) { resp["ok"] = false; resp["err"] = "idx"; sendWebUsbJson(resp); return; }
    String label = req["l"] | "";
    String user = req["u"] | "";
    String pass = req["p"] | "";
    String rawSec = req["s"] | "";
    ScopedStringWipe wu{user}, wp{pass}, ws{rawSec};
    label.trim();
    bool clearS = (req["clear_s"] | 0) == 1;
    bool clearP = (req["clear_p"] | 0) == 1;
    if (!skey::validateLabelUtf8(std::string(label.c_str()), 32, 96)) {
      resp["ok"] = false; resp["err"] = "label";
    } else if (user.length() > 64 || pass.length() > 64) {
      resp["ok"] = false; resp["err"] = "len";
    } else if ((!user.isEmpty() && !skey::isPrintableAscii(std::string(user.c_str()))) ||
               (!pass.isEmpty() && !skey::isPrintableAscii(std::string(pass.c_str())))) {
      resp["ok"] = false; resp["err"] = "ascii";
    } else if (!clearS && !skey::isValidTotpSecretStr(std::string(rawSec.c_str()))) {
      resp["ok"] = false; resp["err"] = "totp";
    } else {
      Account backup = accounts[idx];
      String newLb = encrypt(label);
      String newUn = user.isEmpty() ? "" : encrypt(user);
      String newPw = backup.pw;
      bool pwShouldBeNonEmpty = false;
      if (clearP) newPw = "";
      else if (!pass.isEmpty()) { newPw = encrypt(pass); pwShouldBeNonEmpty = true; }
      String newSc = backup.sc;
      bool scShouldBeNonEmpty = false;
      if (clearS) {
        newSc = "";
      } else if (!skey::isOnlyIgnorableTotpSpace(std::string(rawSec.c_str()))) {
        std::string normSec = skey::normalizeTotpSecretStr(std::string(rawSec.c_str()));
        skey::ScopedStdStringWipe wn{normSec};
        if (!normSec.empty()) { newSc = encrypt(String(normSec.c_str())); scShouldBeNonEmpty = true; }
      }
      if (newLb.isEmpty() || (!user.isEmpty() && newUn.isEmpty()) ||
          (pwShouldBeNonEmpty && newPw.isEmpty()) || (scShouldBeNonEmpty && newSc.isEmpty())) {
        resp["ok"] = false; resp["err"] = "save";
        sendWebUsbJson(resp); return;
      }
      accounts[idx].lb = newLb;
      accounts[idx].un = newUn;
      accounts[idx].pw = newPw;
      accounts[idx].sc = newSc;
      bool ok = saveAccounts();
      if (!ok) {
        accounts[idx] = backup;
        resp["ok"] = false; resp["err"] = "save";
      } else {
        markOledDirty();
        resp["ok"] = true;
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "del") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    int idx = findAccountIdxById(req["id"] | (uint32_t)0);
    if (idx < 0) { resp["ok"] = false; resp["err"] = "idx"; sendWebUsbJson(resp); return; }
    Account removed = accounts[idx];
    int prevIdx = currentAccIdx;
    accounts.erase(accounts.begin() + idx);
    if (currentAccIdx >= (int)accounts.size()) currentAccIdx = max(0, (int)accounts.size() - 1);
    bool ok = saveAccounts();
    if (!ok) {
      accounts.insert(accounts.begin() + idx, removed);
      currentAccIdx = prevIdx;
      resp["ok"] = false; resp["err"] = "save";
    } else {
      markOledDirty();
      resp["ok"] = true;
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "move") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    int idx = findAccountIdxById(req["id"] | (uint32_t)0);
    String dir = req["dir"] | "";
    if (idx < 0 || (dir != "up" && dir != "dn")) {
      resp["ok"] = false; resp["err"] = "arg";
    } else {
      int target = (dir == "up") ? idx - 1 : idx + 1;
      if (target >= 0 && target < (int)accounts.size()) {
        std::swap(accounts[idx], accounts[target]);
        bool ok = saveAccounts();
        if (!ok) {
          std::swap(accounts[idx], accounts[target]);
          resp["ok"] = false; resp["err"] = "save";
        } else {
          markOledDirty();
          resp["ok"] = true;
        }
      } else {
        resp["ok"] = true;
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "fido_info") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    resp["ok"] = true;
    resp["pinSet"] = g_fidoStore.hasPin();
    resp["retries"] = g_fidoStore.getPinRetries();
    resp["policy"] = static_cast<uint8_t>(g_fidoStore.getBackupPolicy());
    resp["rkCount"] = g_fidoStore.residentKeyCount();
    resp["rkMax"] = g_fidoStore.maxResidentKeys();
    std::vector<FidoRkMeta> metas;
    g_fidoStore.listResidentKeyMeta(metas);
    JsonArray arr = resp["rks"].to<JsonArray>();
    for (const auto& m : metas) {
      JsonObject o = arr.add<JsonObject>();
      o["rpId"] = m.rpId;
      o["user"] = m.userName;
      o["disp"] = m.userDisplayName;
      std::string cidHex = skey::bytesToHex(m.credId, 32);
      o["credId"] = cidHex.c_str();
      o["hmac"] = m.hmacSecret;
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "fido_del") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    const char* cidHex = req["credId"] | "";
    uint8_t cid[32] = {0};
    if (!hexToBytes(cidHex, cid, sizeof(cid))) {
      resp["ok"] = false; resp["err"] = "arg";
    } else {
      std::vector<FidoRkMeta> metas;
      g_fidoStore.listResidentKeyMeta(metas);
      const FidoRkMeta* target = nullptr;
      for (const auto& m : metas) {
        if (memcmp(m.credId, cid, sizeof(cid)) == 0) { target = &m; break; }
      }
      if (!target) {
        resp["ok"] = false; resp["err"] = "not_found";
      } else if (isFidoPromptActive() || webServerRunning || currentMode != MODE_BROWSE) {
        resp["ok"] = false; resp["err"] = "busy";
      } else {
        const char* userHint = target->userDisplayName[0] ? target->userDisplayName : target->userName;
        char rpDisp[22];
        size_t rpLen = strlen(target->rpId);
        if (rpLen > 21) {
          snprintf(rpDisp, sizeof(rpDisp), "..%s", target->rpId + (rpLen - 19));
        } else {
          memcpy(rpDisp, target->rpId, rpLen);
          rpDisp[rpLen] = '\0';
        }
        if (!promptWebUsbPhysicalConfirm("DELETE PASSKEY?", rpDisp, userHint, 30000)) {
          resp["ok"] = false; resp["err"] = "denied";
        } else if (webUsbResetPending || !checkWebUsbSession(tok, false)) {
          resp["ok"] = false; resp["err"] = "auth";
        } else if (!g_fidoStore.deleteResidentKeyByCredId(cid, sizeof(cid))) {
          resp["ok"] = false; resp["err"] = "not_found";
        } else {
          g_fidoClearCachesPending = true;
          resp["ok"] = true;
        }
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "set_ap_pw") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!req["fixed"].is<bool>()) {
      resp["ok"] = false; resp["err"] = "param";
      sendWebUsbJson(resp);
      return;
    }
    bool wantFixed = req["fixed"].as<bool>();
    if (!wantFixed) {
      if (clearFixedWifiPassword()) {
        resp["ok"] = true;
        resp["apFixed"] = false;
      } else {
        resp["ok"] = false; resp["err"] = "save";
      }
    } else {
      String pw = req["pw"] | "";
      ScopedStringWipe wp{pw};
      if (pw.isEmpty()) {
        char savedPw[sizeof(wifiPassword)];
        memcpy(savedPw, wifiPassword, sizeof(savedPw));
        generateWifiPassword();
        pw = String(wifiPassword);
        memcpy(wifiPassword, savedPw, sizeof(wifiPassword));
        skey::secureZero(savedPw, sizeof(savedPw));
      }
      if (!validateApWifiPassword(pw)) {
        resp["ok"] = false; resp["err"] = "pw";
      } else if (!setFixedWifiPassword(pw)) {
        resp["ok"] = false; resp["err"] = "save";
      } else {
        resp["ok"] = true;
        resp["apFixed"] = true;
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "change_pin") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    unsigned long now = millis();
    if (pinLocked) {
      invalidateWebUsbSession();
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = true;
      resp["retryAfter"] = 0; resp["remain"] = 0;
      sendWebUsbJson(resp); return;
    }
    uint32_t activeRetry = remainingLockSeconds(pinLockUntil, now);
    if (activeRetry > 0) {
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = false;
      resp["retryAfter"] = activeRetry;
      resp["remain"] = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
      sendWebUsbJson(resp); return;
    }
    String oldPin = req["oldPin"] | "";
    String newPin = req["newPin"] | "";
    ScopedStringWipe wo{oldPin}, wn{newPin};
    oldPin.toUpperCase();
    newPin.toUpperCase();
    bool validNew = (newPin.length() == PIN_LEN);
    if (validNew) {
      for (int i = 0; i < PIN_LEN; ++i) {
        if (!isPinChar((uint8_t)newPin[i])) { validNew = false; break; }
      }
    }
    if (!validNew) {
      resp["ok"] = false; resp["err"] = "invalid";
    } else if (!verifyPinString(oldPin)) {
      notePinFailure();
      uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
      bool lockedNow = pinLocked || (retryAfter > 0);
      if (lockedNow) invalidateWebUsbSession();
      resp["ok"] = false;
      resp["locked"] = lockedNow;
      resp["perm"] = pinLocked;
      resp["retryAfter"] = retryAfter;
      resp["remain"] = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
    } else {
      notePinSuccess();
      if (!commitNewPin(newPin.c_str(), false)) {
        resp["ok"] = false; resp["err"] = "save";
      } else {
        invalidateWebSession();
        resetWebUsbExportState();
        resetWebUsbRestoreState();
        const char* chars = "abcdefghijklmnopqrstuvwxyz0123456789";
        for (int i = 0; i < 32; ++i) webUsbToken[i] = chars[skey::randomIndex(36, espRngWrap)];
        webUsbToken[32] = '\0';
        unsigned long sessNow = millis();
        webUsbSessValid = true;
        webUsbSessExpiry = nonZeroMs(sessNow + WEB_SESSION_MS);
        webUsbSessAbsExpiry = nonZeroMs(sessNow + WEB_SESSION_ABS_MS);
        resp["ok"] = true;
        resp["tok"] = webUsbToken;
        feedback(60, 0x00FF00);
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_begin") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    unsigned long now = millis();
    if (pinLocked) {
      invalidateWebUsbSession();
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = true;
      resp["retryAfter"] = 0; resp["remain"] = 0;
      sendWebUsbJson(resp); return;
    }
    uint32_t activeRetry = remainingLockSeconds(pinLockUntil, now);
    if (activeRetry > 0) {
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = false;
      resp["retryAfter"] = activeRetry;
      resp["remain"] = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
      sendWebUsbJson(resp); return;
    }
    String pin = req["pin"] | "";
    ScopedStringWipe wp{pin};
    pin.toUpperCase();
    if (!verifyPinString(pin)) {
      notePinFailure();
      uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
      bool lockedNow = pinLocked || (retryAfter > 0);
      if (lockedNow) invalidateWebUsbSession();
      resp["ok"] = false;
      resp["err"] = "pin";
      resp["locked"] = lockedNow;
      resp["perm"] = pinLocked;
      resp["retryAfter"] = retryAfter;
      resp["remain"] = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
      sendWebUsbJson(resp); return;
    }
    notePinSuccess();
    unsigned long expNow = millis();
    webUsbExportValid = true;
    webUsbExportExpiry = nonZeroMs(expNow + WEBUSB_EXPORT_WINDOW_MS);
    webUsbExportAbsExpiry = nonZeroMs(expNow + WEBUSB_EXPORT_ABS_MS);
    webUsbExportFidoOk = false;

    auto pol = g_fidoStore.getBackupPolicy();
    resp["ok"] = true;
    resp["accCount"] = accounts.size();
    resp["fidoPolicy"] = static_cast<uint8_t>(pol);
    resp["exportable"] = (pol == skey::fido::BackupPolicy::EXPORTABLE_SEED);
    resp["rkCount"] = g_fidoStore.residentKeyCount();
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_get_acc") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!checkWebUsbExportAuth()) {
      resp["ok"] = false; resp["err"] = "reauth";
      sendWebUsbJson(resp); return;
    }
    webUsbExportExpiry = nonZeroMs(millis() + WEBUSB_EXPORT_WINDOW_MS);
    int idx = req["idx"] | -1;
    if (idx < 0 || idx >= (int)accounts.size()) {
      resp["ok"] = false; resp["err"] = "idx";
    } else {
      const Account& a = accounts[idx];
      String lb = decrypt(a.lb);
      String un = a.un.isEmpty() ? "" : decrypt(a.un);
      String pw = a.pw.isEmpty() ? "" : decrypt(a.pw);
      String sc = a.sc.isEmpty() ? "" : decrypt(a.sc);
      ScopedStringWipe wl{lb}, wu{un}, wp{pw}, ws{sc};
      resp["ok"] = true;
      resp["l"] = lb;
      resp["u"] = un;
      resp["p"] = pw;
      resp["s"] = sc;
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_get_fido") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!checkWebUsbExportAuth()) {
      resp["ok"] = false; resp["err"] = "reauth";
      sendWebUsbJson(resp); return;
    }
    if (g_fidoStore.getBackupPolicy() != skey::fido::BackupPolicy::EXPORTABLE_SEED) {
      resp["ok"] = false; resp["err"] = "hw_bound";
      sendWebUsbJson(resp); return;
    }
    if (isFidoPromptActive() || webServerRunning || currentMode != MODE_BROWSE) {
      resp["ok"] = false; resp["err"] = "busy";
      sendWebUsbJson(resp); return;
    }
    if (!promptWebUsbPhysicalConfirm("EXPORT FIDO?", "Seed + Passkeys", "Check PC prompt", 30000)) {
      resp["ok"] = false; resp["err"] = "denied";
      sendWebUsbJson(resp); return;
    }
    if (!checkWebUsbSession(tok, false) || !checkWebUsbExportAuth()) {
      resetWebUsbExportState();
      resp["ok"] = false; resp["err"] = "reauth";
      sendWebUsbJson(resp); return;
    }
    uint8_t seed[32] = {0};
    if (!g_fidoStore.exportMasterSecretIfAllowed(seed)) {
      resp["ok"] = false; resp["err"] = "hw_bound";
    } else {
      webUsbExportFidoOk = true;
      webUsbExportExpiry = nonZeroMs(millis() + WEBUSB_EXPORT_WINDOW_MS);
      std::string seedHex = skey::bytesToHex(seed, sizeof(seed));
      skey::secureZero(seed, sizeof(seed));
      skey::ScopedStdStringWipe ws{seedHex};
      resp["ok"] = true;
      resp["msecret"] = seedHex.c_str();
      resp["rkCount"] = g_fidoStore.residentKeyCount();
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_get_rk") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!checkWebUsbExportAuth() || !webUsbExportFidoOk) {
      resp["ok"] = false; resp["err"] = "reauth";
      sendWebUsbJson(resp); return;
    }
    webUsbExportExpiry = nonZeroMs(millis() + WEBUSB_EXPORT_WINDOW_MS);
    if (g_fidoStore.getBackupPolicy() != skey::fido::BackupPolicy::EXPORTABLE_SEED) {
      resp["ok"] = false; resp["err"] = "hw_bound";
    } else {
      int idx = req["idx"] | -1;
      skey::fido::ResidentKeyRecord rec;
      if (idx < 0 || !g_fidoStore.getResidentKeyByOrdinal((size_t)idx, rec)) {
        resp["ok"] = false; resp["err"] = "idx";
      } else {
        std::string rphHex = skey::bytesToHex(rec.rpIdHash, 32);
        std::string cidHex = skey::bytesToHex(rec.credId, 32);
        std::string pkHex  = skey::bytesToHex(rec.privKey, 32);
        std::string uidHex = skey::bytesToHex(rec.userId, rec.userIdLen);
        skey::ScopedStdStringWipe wp{pkHex};
        resp["ok"] = true;
        resp["rpId"] = rec.rpId;
        resp["userName"] = rec.userName;
        resp["userDisp"] = rec.userDisplayName;
        resp["credProtect"] = rec.credProtect;
        resp["hmac"] = rec.hmacSecret;
        resp["rpIdHash"] = rphHex.c_str();
        resp["credId"] = cidHex.c_str();
        resp["privKey"] = pkHex.c_str();
        resp["userId"] = uidHex.c_str();
        rec.wipeSecrets();
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_restore_begin") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    unsigned long now = millis();
    if (pinLocked) {
      invalidateWebUsbSession();
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = true;
      sendWebUsbJson(resp); return;
    }
    uint32_t activeRetry = remainingLockSeconds(pinLockUntil, now);
    if (activeRetry > 0) {
      resp["ok"] = false; resp["locked"] = true; resp["perm"] = false;
      resp["retryAfter"] = activeRetry;
      sendWebUsbJson(resp); return;
    }
    String pin = req["pin"] | "";
    ScopedStringWipe wp{pin};
    pin.toUpperCase();
    if (!verifyPinString(pin)) {
      notePinFailure();
      uint32_t retryAfter = remainingLockSeconds(pinLockUntil, millis());
      bool lockedNow = pinLocked || (retryAfter > 0);
      if (lockedNow) invalidateWebUsbSession();
      resp["ok"] = false;
      resp["err"] = "pin";
      resp["locked"] = lockedNow;
      resp["perm"] = pinLocked;
      resp["retryAfter"] = retryAfter;
      resp["remain"] = max(0, MAX_PIN_FAIL_PERM - pinFailCount);
      sendWebUsbJson(resp); return;
    }
    notePinSuccess();

    bool doAcc = req["restoreAccounts"] | false;
    bool doFido = req["restoreFido"] | false;
    if (!doAcc && !doFido) {
      resp["ok"] = false; resp["err"] = "arg";
      sendWebUsbJson(resp); return;
    }
    if (doFido && isFidoPromptActive()) {
      resp["ok"] = false; resp["err"] = "busy";
      sendWebUsbJson(resp); return;
    }
    resetWebUsbRestoreState();
    if (doFido) {
      const char* seedHex = req["msecret"] | "";
      if (!hexToBytes(seedHex, webUsbRestoreSeed, 32) || !g_fidoStore.stageRestoreFidoBegin()) {
        resetWebUsbRestoreState();
        resp["ok"] = false; resp["err"] = "seed";
        sendWebUsbJson(resp); return;
      }
      webUsbRestoreFido = true;
    }
    unsigned long resNow = millis();
    webUsbRestoreAccounts = doAcc;
    webUsbRestoreActive = true;
    webUsbRestoreExpiry = nonZeroMs(resNow + WEBUSB_RESTORE_WINDOW_MS);
    webUsbRestoreAbsExpiry = nonZeroMs(resNow + WEBUSB_RESTORE_ABS_MS);
    resp["ok"] = true;
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_restore_abort") == 0) {
    resetWebUsbRestoreState();
    JsonDocument resp(WipingJsonAllocator::instance()); resp["ok"] = true;
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_put_acc") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!webUsbRestoreActive || !webUsbRestoreAccounts) {
      resp["ok"] = false; resp["err"] = "state";
    } else if ((int)webUsbRestoreAccStage.size() >= MAX_ACCOUNTS) {
      resp["ok"] = false; resp["err"] = "full";
    } else {
      String label = req["l"] | "";
      String user = req["u"] | "";
      String pass = req["p"] | "";
      String rawSec = req["s"] | "";
      ScopedStringWipe wu{user}, wp{pass}, ws{rawSec};
      label.trim();
      if (!skey::validateLabelUtf8(std::string(label.c_str()), 32, 96)) {
        resp["ok"] = false; resp["err"] = "label";
      } else if (user.length() > 64 || pass.length() > 64) {
        resp["ok"] = false; resp["err"] = "len";
      } else if ((!user.isEmpty() && !skey::isPrintableAscii(std::string(user.c_str()))) ||
                 (!pass.isEmpty() && !skey::isPrintableAscii(std::string(pass.c_str())))) {
        resp["ok"] = false; resp["err"] = "ascii";
      } else if (!skey::isValidTotpSecretStr(std::string(rawSec.c_str()))) {
        resp["ok"] = false; resp["err"] = "totp";
      } else {
        std::string normSec = skey::normalizeTotpSecretStr(std::string(rawSec.c_str()));
        skey::ScopedStdStringWipe wn{normSec};
        Account a;
        a.id = 0; // assigned on commit
        a.lb = encrypt(label);
        a.un = user.isEmpty() ? "" : encrypt(user);
        a.pw = pass.isEmpty() ? "" : encrypt(pass);
        a.sc = normSec.empty() ? "" : encrypt(String(normSec.c_str()));
        if (a.lb.isEmpty() || (!user.isEmpty() && a.un.isEmpty()) ||
            (!pass.isEmpty() && a.pw.isEmpty()) || (!normSec.empty() && a.sc.isEmpty())) {
          resp["ok"] = false; resp["err"] = "save";
        } else {
          webUsbRestoreAccStage.push_back(a);
          webUsbRestoreExpiry = nonZeroMs(millis() + WEBUSB_RESTORE_WINDOW_MS);
          resp["ok"] = true;
        }
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_put_rk") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!webUsbRestoreActive || !webUsbRestoreFido) {
      resp["ok"] = false; resp["err"] = "state";
    } else if (webUsbRestoreRkCount >= Esp32FidoStore::MAX_RK_SLOTS) {
      resp["ok"] = false; resp["err"] = "full";
    } else {
      const char* rphHex = req["rpIdHash"] | "";
      const char* cidHex = req["credId"] | "";
      const char* pkHex  = req["privKey"] | "";
      const char* uidHex = req["userId"] | "";
      size_t uidHexLen = strlen(uidHex);
      uint8_t cp = 1;
      bool hasCp = false;
      JsonVariantConst cpVar;
      for (JsonPairConst kv : req.as<JsonObjectConst>()) {
        if (kv.key() == "credProtect") { hasCp = true; cpVar = kv.value(); break; }
      }
      if (hasCp) {
        if (!cpVar.is<int>()) {
          resp["ok"] = false; resp["err"] = "credProtect";
          sendWebUsbJson(resp); return;
        }
        int cpVal = cpVar.as<int>();
        if (cpVal < 1 || cpVal > 3) {
          resp["ok"] = false; resp["err"] = "credProtect";
          sendWebUsbJson(resp); return;
        }
        cp = static_cast<uint8_t>(cpVal);
      }
      skey::fido::ResidentKeyRecord rec;
      bool hexOk = hexToBytes(rphHex, rec.rpIdHash, 32) &&
                   hexToBytes(cidHex, rec.credId, 32) &&
                   hexToBytes(pkHex, rec.privKey, 32) &&
                   (uidHexLen >= 2 && uidHexLen <= 128 && (uidHexLen % 2 == 0)) &&
                   hexToBytes(uidHex, rec.userId, uidHexLen / 2);
      if (!hexOk) {
        rec.wipeSecrets();
        resp["ok"] = false; resp["err"] = "hex";
      } else {
        rec.userIdLen = static_cast<uint8_t>(uidHexLen / 2);
        rec.credProtect = cp;
        rec.hmacSecret = req["hmac"] | false;
        const char* rpIdRaw = req["rpId"] | "";
        size_t rpIdRawLen = strlen(rpIdRaw);
        if (rpIdRawLen <= skey::fido::FIDO_MAX_RP_ID_LEN) {
          memcpy(rec.rpId, rpIdRaw, rpIdRawLen);
          rec.rpId[rpIdRawLen] = '\0';
        }
        const char* userNameRaw = req["userName"] | "";
        const char* userDispRaw = req["userDisp"] | "";
        size_t userNameRawLen = strlen(userNameRaw);
        size_t userDispRawLen = strlen(userDispRaw);
        bool userLenOk = (userNameRawLen < sizeof(rec.userName)) &&
                         (userDispRawLen < sizeof(rec.userDisplayName));
        if (userLenOk) {
          memcpy(rec.userName, userNameRaw, userNameRawLen + 1);
          memcpy(rec.userDisplayName, userDispRaw, userDispRawLen + 1);
        }
        uint8_t pubX[32] = {0}, pubY[32] = {0};
        bool keyOk = g_fidoCrypto.p256PublicFromPrivate(rec.privKey, pubX, pubY);
        skey::secureZero(pubX, sizeof(pubX));
        skey::secureZero(pubY, sizeof(pubY));
        bool rpValid = (rpIdRawLen >= 1 && rpIdRawLen <= skey::fido::FIDO_MAX_RP_ID_LEN);
        for (size_t i = 0; rpValid && i < rpIdRawLen; ++i) {
          unsigned char c = static_cast<unsigned char>(rpIdRaw[i]);
          if (c <= 0x20U || c > 0x7EU) rpValid = false;
        }
        bool userValid = userLenOk &&
                         (rec.userName[0] == '\0' || skey::validateLabelUtf8(std::string(rec.userName), 64, 64)) &&
                         (rec.userDisplayName[0] == '\0' || skey::validateLabelUtf8(std::string(rec.userDisplayName), 64, 64));
        bool rpHashOk = false;
        if (rpValid) {
          uint8_t calcRpHash[32] = {0};
          rpHashOk = g_fidoCrypto.sha256(reinterpret_cast<const uint8_t*>(rpIdRaw), rpIdRawLen, calcRpHash) &&
                     skey::ctEqual(calcRpHash, rec.rpIdHash, 32);
        }
        bool dupCred = false;
        for (size_t i = 0; i < webUsbRestoreRkCount; ++i) {
          if (memcmp(webUsbRestoreCredIds[i], rec.credId, 32) == 0) { dupCred = true; break; }
        }
        if (!keyOk) {
          rec.wipeSecrets();
          resp["ok"] = false; resp["err"] = "key";
        } else if (!rpHashOk) {
          rec.wipeSecrets();
          resp["ok"] = false; resp["err"] = "rpid";
        } else if (!userValid) {
          rec.wipeSecrets();
          resp["ok"] = false; resp["err"] = "user";
        } else if (dupCred) {
          rec.wipeSecrets();
          resp["ok"] = false; resp["err"] = "dup";
        } else {
          bool ok = g_fidoStore.stageRestoreRk(static_cast<uint8_t>(webUsbRestoreRkCount),
                                               webUsbRestoreSeed, rec);
          if (ok) {
            memcpy(webUsbRestoreCredIds[webUsbRestoreRkCount], rec.credId, 32);
            webUsbRestoreRkCount++;
            webUsbRestoreExpiry = nonZeroMs(millis() + WEBUSB_RESTORE_WINDOW_MS);
            resp["ok"] = true;
          } else {
            resp["ok"] = false; resp["err"] = "stage";
          }
          rec.wipeSecrets();
        }
      }
    }
    sendWebUsbJson(resp);
    return;
  }

  if (strcmp(cmd, "backup_restore_commit") == 0) {
    JsonDocument resp(WipingJsonAllocator::instance());
    if (!webUsbRestoreActive) {
      resp["ok"] = false; resp["err"] = "state";
      sendWebUsbJson(resp); return;
    }
    if (isFidoPromptActive() || webServerRunning || currentMode != MODE_BROWSE) {
      resetWebUsbRestoreState();
      resp["ok"] = false; resp["err"] = "busy";
      sendWebUsbJson(resp); return;
    }
    const char* cTitle = (webUsbRestoreAccounts && webUsbRestoreFido) ? "RESTORE ALL?"
                         : (webUsbRestoreFido ? "RESTORE FIDO?" : "RESTORE VAULT?");
    const char* cLine1 = (webUsbRestoreAccounts && webUsbRestoreFido) ? "Vault + Passkeys"
                         : (webUsbRestoreFido ? "Overwrites Seed" : "Overwrites Accts");
    const char* cLine2 = webUsbRestoreFido ? "Wipes FIDO PIN" : "& TOTP secrets";
    if (!promptWebUsbPhysicalConfirm(cTitle, cLine1, cLine2, 30000)) {
      resetWebUsbRestoreState();
      resp["ok"] = false; resp["err"] = "denied";
      sendWebUsbJson(resp); return;
    }
    unsigned long postNow = millis();
    if (!checkWebUsbSession(tok, false) || !webUsbRestoreActive ||
        !skey::isTimeActive((uint32_t)webUsbRestoreExpiry, (uint32_t)postNow) ||
        !skey::isTimeActive((uint32_t)webUsbRestoreAbsExpiry, (uint32_t)postNow)) {
      resetWebUsbRestoreState();
      resp["ok"] = false; resp["err"] = "state";
      sendWebUsbJson(resp); return;
    }
    bool ok = true;
    bool rollbackFailed = false;
    bool fidoCommitted = false;
    bool fidoCleanupFailed = false;
    if (webUsbRestoreFido) {
      // 合併還原時先將 Vault 寫入 /vault.restore，綁定 commitRestoreFido() 的 .pending 提交點避免 split-brain
      if (webUsbRestoreAccounts) {
        for (auto& a : webUsbRestoreAccStage) {
          a.id = allocateAccountId();
        }
        ok = saveAccountsListTo(webUsbRestoreAccStage, "/vault.restore", "/vault.tmp");
      } else {
        ScopedFsLock lock;
        if (LittleFS.exists("/vault.restore") && !LittleFS.remove("/vault.restore")) {
          ok = false;
        }
      }
      if (ok) {
        ok = g_fidoStore.commitRestoreFido(webUsbRestoreSeed, webUsbRestoreRkCount, &fidoCommitted);
        g_fidoClearAuthPending = true;
        if (ok) {
          if (webUsbRestoreAccounts) {
            accounts = std::move(webUsbRestoreAccStage);
            if (currentAccIdx >= (int)accounts.size()) currentAccIdx = max(0, (int)accounts.size() - 1);
          }
        } else if (fidoCommitted) {
          fidoCleanupFailed = true;
        } else {
          ScopedFsLock lock;
          if (LittleFS.exists("/vault.restore")) LittleFS.remove("/vault.restore");
        }
      } else {
        ScopedFsLock lock;
        if (LittleFS.exists("/vault.restore")) LittleFS.remove("/vault.restore");
      }
    } else if (webUsbRestoreAccounts) {
      std::vector<Account> oldAcc = accounts;
      int oldIdx = currentAccIdx;
      for (auto& a : webUsbRestoreAccStage) {
        a.id = allocateAccountId();
      }
      accounts = webUsbRestoreAccStage;
      if (currentAccIdx >= (int)accounts.size()) currentAccIdx = max(0, (int)accounts.size() - 1);
      if (!saveAccounts()) {
        accounts = std::move(oldAcc);
        currentAccIdx = oldIdx;
        ok = false;
      }
    }
    if (fidoCleanupFailed) {
      // 重啟前持續封鎖 CTAP2，避免 150ms 視窗內寫入的 PIN / signcnt 被開機 roll-forward 清除
      g_fidoBusyExternal = true;
      setFidoPromptAllowed(false);
    }
    resetWebUsbRestoreState(!fidoCleanupFailed);
    if (fidoCleanupFailed) {
      markOledDirty();
      resp["ok"] = false; resp["err"] = "cleanup";
      sendWebUsbJson(resp);
      delay(150);
      ESP.restart();
      return;
    }
    if (ok) {
      markOledDirty();
      feedback(80, 0x00FF00);
      resp["ok"] = true;
    } else {
      resp["ok"] = false; resp["err"] = rollbackFailed ? "rollback" : "commit";
    }
    sendWebUsbJson(resp);
    return;
  }

  JsonDocument resp(WipingJsonAllocator::instance()); resp["ok"] = false; resp["err"] = "cmd";
  sendWebUsbJson(resp);
}

void performFactoryWipe() {
  g_fidoBusyExternal = true;
  setFidoPromptAllowed(false);
  cfg.bleKbdEnabled = false;
  if (webServerRunning) stopWebServer();
  skeyBleKbdStop();
  if (!skeyBleKbdClearBonds()) showFatalError("BLE wipe failed");
  {
    ScopedFidoOpLock opLock;
    ScopedFsLock lock;
    // 先清 FIDO NVS，避免失敗時裝置已清 config/vault 而重開機誤進 MODE_FIRST_BOOT 卻殘留舊 FIDO seed/PIN
    Preferences prefs;
    if (!prefs.begin("skey_fido", false)) showFatalError("FIDO NVS wipe failed");
    bool fidoCleared = prefs.clear();
    prefs.end();
    if (!fidoCleared) showFatalError("FIDO NVS clear fail");
    if (!prefs.begin("skey", false)) showFatalError("NVS wipe failed");
    bool cleared = prefs.clear();
    prefs.end();
    if (!cleared) showFatalError("NVS clear failed");
    if (!LittleFS.format()) showFatalError("FS wipe failed");
  }
  skey::secureZero(deviceMasterKey, sizeof(deviceMasterKey));
  skey::secureZero(aesKey, sizeof(aesKey));
  skey::secureZero(hmacKey, sizeof(hmacKey));
  feedback(500, 0xFF0000);
  ESP.restart();
}

static bool hasAnyNvsState() {
  Preferences p;
  if (!p.begin("skey", false)) return true; // fail-closed
  bool skeyUsed = p.isKey("devkey") || p.isKey("vaultVer") || p.isKey("pinFail") ||
                  p.isKey("pinLocked") || p.isKey("pinLockEnd") || p.isKey("rcFail") ||
                  p.isKey("rcLockEnd") || p.isKey("rcWipe");
  p.end();
  if (skeyUsed) return true;
  Preferences pf;
  if (!pf.begin("skey_fido", false)) return true; // fail-closed
  bool fidoUsed = pf.isKey("msecret") || pf.isKey("pinSet") || pf.isKey("pinHash") ||
                  pf.isKey("pinRet") || pf.isKey("signcnt") || pf.isKey("bkpol") ||
                  pf.isKey("rgen");
  pf.end();
  return fidoUsed || skeyBleKbdHasNvsBonds();
}

// ============================================================
// 13. Setup
// ============================================================
void setup() {
  DBG_BEGIN();
  pinMode(PIN_K1, INPUT_PULLUP); pinMode(PIN_K2, INPUT_PULLUP);
  pinMode(PIN_K3, INPUT_PULLUP); pinMode(PIN_K4, INPUT_PULLUP);
  pinMode(PIN_MOTOR, OUTPUT); digitalWrite(PIN_MOTOR, LOW);
  Wire.begin(PIN_SDA, PIN_SCL);
  Wire.setClock(100000);
  delay(100);

  u8g2.setI2CAddress(0x3C * 2);
  u8g2.setBusClock(100000);
  if (!u8g2.begin()) showFatalError("OLED init failed");
  if (!rtc.begin()) showFatalError("RTC init failed");

  bool rtcPowerLost = rtc.lostPower();
  if (rtcPowerLost) {
    rtc.adjust(DateTime(F(__DATE__), F(__TIME__)));
  }
  bool nvsHasPriorState = hasAnyNvsState();
  if (!LittleFS.begin(false)) {
    // 僅於 NVS 確認完全空白（全新或 erase_flash）才允許初始化空白檔案系統，避免異常掛載失敗靜默清空資料
    if (nvsHasPriorState || !LittleFS.begin(true)) {
      showFatalError("LittleFS failed");
    }
  }
  g_fsMutex = xSemaphoreCreateMutex();
  if (!g_fsMutex) showFatalError("FS mutex failed");
  g_fidoOpMutex = xSemaphoreCreateMutex();
  if (!g_fidoOpMutex) showFatalError("FIDO mutex failed");

  auto postRc = skey::fido::runCryptoSelfTest(g_fidoCrypto);
  g_cryptoPostCode = static_cast<uint8_t>(postRc);
  if (postRc != skey::fido::CryptoPostError::OK) {
    char postErr[32];
    snprintf(postErr, sizeof(postErr), "Crypto POST #%u", static_cast<unsigned>(g_cryptoPostCode));
    showFatalError(postErr);
  }
  g_cryptoPostPassed = true;
  if (!g_fidoStore.recoverInterruptedRestore()) showFatalError("FIDO recovery");
  if (!g_fidoStore.ensureInitialized()) showFatalError("FIDO NVS init err");

  initDeviceKey();
  loadConfig();
  if (rtcPowerLost && cfg.timeSyncedUtc) {
    cfg.timeSyncedUtc = false;
    saveConfig();
  }
  loadFailCounts(rtcPowerLost);
  applyBrightness();
  loadAccounts();
  initWebServerRoutes();

  // 避開 Espressif USB-Serial/JTAG 保留 PID (0x1001，Windows libwdi JTAG 驅動會劫持 MI_02)
  // 並區分 Hybrid / FIDO-Only PID，避免 Windows usbflags 快取錯用 MS OS 2.0 bFirstInterface
  static constexpr uint16_t USB_PID_HYBRID    = 0x40A1;
  static constexpr uint16_t USB_PID_FIDO_ONLY = 0x40A2;
  USB.PID(cfg.usbMode == USB_MODE_FIDO_ONLY ? USB_PID_FIDO_ONLY : USB_PID_HYBRID);
  USB.firmwareVersion(0x0310);
  USB.productName("SKey Pro"); USB.manufacturerName("SKey");
  USB.usbPower(100); USB.usbVersion(0x0210); USB.webUSB(false);
  USB.onEvent(usbHidEventCallback);
  if (cfg.usbMode == USB_MODE_HYBRID) {
    pHid = new USBHID();
    pKeyboard = new USBHIDKeyboard();
    pKeyboard->onEvent(usbHidEventCallback);
    pKeyboard->begin();
  }
  // 介面順序由 esp32-hal-tinyusb.c 枚舉決定：HID(IF0) -> VENDOR(IF1/0) -> CUSTOM(FIDO)
  uint8_t webUsbItf = (cfg.usbMode == USB_MODE_HYBRID) ? 1 : 0;
  if (!skeyWebUsbInit(webUsbItf, cfg.webUsbNotify)) showFatalError("WebUSB init fail");
  if (!skeyFidoUsbInit()) showFatalError("FIDO USB init fail");
  USB.begin();
  if (xTaskCreate(fidoTaskMain, "fido", 16384, nullptr, 3, nullptr) != pdPASS) {
    showFatalError("FIDO task failed");
  }
  pixel.begin();
  feedback(300, 0x00FF00);
  lastActivityMs = millis();
  markOledDirty();
  if (!cfg.isInitialized) {
    if (LittleFS.exists("/vault.json") || LittleFS.exists("/vault.restore") ||
        g_fidoStore.hasUsageState() || skeyBleKbdHasNvsBonds() ||
        pinLocked || pinFailCount > 0 ||
        rcFailCount > 0 || rcWipePending || pinLockEndEpoch != 0 || rcLockEndEpoch != 0) {
      showFatalError("Config missing");
    }
    currentMode = MODE_FIRST_BOOT;
  }
  skeyBleKbdSetPairAllowed(false);
  if (canRunBleKbd()) {
    skeyBleKbdStart();
  }
}

// ============================================================
// 14. Loop
// ============================================================
void loop() {
  handleWebUsbLoop();
  if (g_fidoWinkPending) {
    g_fidoWinkPending = false;
    recordActivity();
    wakeOled();
    feedback(120, 0x00AAFF);
  }
  skeyBleKbdTick();
  static bool lastBleConn = false;
  static bool lastBleRun  = false;
  static uint32_t lastBlePairSec = 0;
  bool curBleConn = skeyBleKbdIsConnected();
  bool curBleRun  = skeyBleKbdIsRunning();
  uint32_t curBlePairSec = skeyBleKbdPairWindowRemainingSec();
  if (curBleConn != lastBleConn || curBleRun != lastBleRun ||
      (currentMode == MODE_SYS_MENU && curBlePairSec != lastBlePairSec)) {
    lastBleConn = curBleConn;
    lastBleRun = curBleRun;
    lastBlePairSec = curBlePairSec;
    markOledDirty();
  }

  if (currentMode == MODE_CONFIG || currentMode == MODE_WEB_CONNECTED) {
    dnsServer.processNextRequest();
    server.handleClient();
    if ((millis() - lastWebActivityMs) >= WEB_IDLE_TIMEOUT_MS) {
      stopWebServer();
      currentMode = pinLocked ? MODE_PIN_LOCKED : MODE_BROWSE;
      markOledDirty();
      recordActivity();
      feedback(100, 0xFF6600);
    } else if (currentMode == MODE_WEB_CONNECTED &&
               (millis() - webConnectedTime) > WEB_CONNECTED_MS) {
      currentMode = MODE_CONFIG;
      markOledDirty();
    }
  } else if (webServerRunning) {
    stopWebServer();
  }

  // ── RC 50 次失敗待確認清除（必須在阻塞式 getButton() 之前處理）────
  if (rcWipePending || currentMode == MODE_RC_WIPE) {
    skeyBleKbdSetPairAllowed(false);
    if (skeyBleKbdIsRunning()) {
      skeyBleKbdCancelPairPrompt(false);
      skeyBleKbdStop();
    }
    if (webServerRunning) { delay(150); stopWebServer(); }
    currentMode = MODE_RC_WIPE;

    static unsigned long wipeHoldStart = 0;
    bool k1 = (digitalRead(PIN_K1) == LOW);
    bool k2 = (digitalRead(PIN_K2) == LOW);
    bool k3 = (digitalRead(PIN_K3) == LOW);
    bool k4 = (digitalRead(PIN_K4) == LOW);
    if (k1 || k2 || k3 || k4) {
      recordActivity();
      if (oledAsleep) {
        wakeOled();
        rcWipeWaitRelease = true;
        wipeHoldStart = 0;
        delay(50);
        return;
      }
    }

    if (rcWipeWaitRelease) {
      wipeHoldStart = 0;
      if (!k1 && !k2 && !k3 && !k4) rcWipeWaitRelease = false;
    } else if (k1 && k3 && !k2 && !k4) {
      if (wipeHoldStart == 0) wipeHoldStart = millis();
      if ((millis() - wipeHoldStart) >= 5000UL) {
        performFactoryWipe();
      }
    } else {
      wipeHoldStart = 0;
      if (k4) {
        while (digitalRead(PIN_K4) == LOW) delay(10);
        delay(20);
        rcWipePending = false;
        saveFailCounts();
        recordActivity();
        currentMode = pinLocked ? MODE_PIN_LOCKED : MODE_BROWSE;
        lastDrawnMode = -1;
        if (canRunBleKbd() && !skeyBleKbdIsRunning()) {
          skeyBleKbdStart();
        }
        markOledDirty();
        feedback(50, 0xFF6600);
        return;
      }
    }

    if (!oledAsleep && (millis() - lastActivityMs) >= OLED_SLEEP_MS) {
      sleepOled();
    }
    int curWipeRem = -1;
    if (wipeHoldStart > 0) {
      unsigned long elapsed = millis() - wipeHoldStart;
      curWipeRem = (elapsed < 5000UL) ? (int)((5000UL - elapsed + 999UL) / 1000UL) : 0;
    }
    if (!oledAsleep &&
        (oledDirty || lastDrawnMode != (int)MODE_RC_WIPE || curWipeRem != lastDrawnWipeRem)) {
      lastDrawnMode = (int)MODE_RC_WIPE;
      lastDrawnWipeRem = curWipeRem;
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      u8g2.drawStr(4, 16, "!! WARNING !!");
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(4, 30, "50 RC failures");
      if (curWipeRem >= 0) {
        char wbuf[24];
        snprintf(wbuf, sizeof(wbuf), "Wiping in %ds...", curWipeRem);
        u8g2.drawStr(4, 42, wbuf);
      } else {
        u8g2.drawStr(4, 42, "Hold K1+K3 5s: wipe");
      }
      u8g2.drawStr(4, 58, "Press K4: cancel");
      u8g2.sendBuffer();
      oledDirty = false;
    }
    delay(50);
    return;
  }

  // ── FIDO2 OLED WYSIWYS 確認攔截（在 getButton 前繪製，序號保護防競態與 350ms 防點擊劫持）──
  static SystemMode fidoReturnMode = MODE_BROWSE;
  static uint32_t fidoDrawnSeq = 0;
  static int lastDrawnFidoSec = -1;
  static unsigned long fidoPromptReadyMs = 0;
  static bool fidoWaitRelease = false;
  bool canPromptFido = cfg.isInitialized && !pinLocked && !rcWipePending &&
                       !isLockActive(pinLockUntil, millis()) && !webServerRunning &&
                       (currentMode == MODE_BROWSE || currentMode == MODE_FIDO_PROMPT);
  if (!canPromptFido) {
    setFidoPromptAllowed(false);
  } else if (currentMode == MODE_BROWSE) {
    setFidoPromptAllowed(true);
  }
  FidoPromptSnapshot fidoSnap;
  snapshotFidoPrompt(fidoSnap);
  if (fidoSnap.active && !canPromptFido) {
    setFidoPromptAllowed(false);
    fidoSnap.active = false;
  }
  if (fidoSnap.active && (currentMode != MODE_FIDO_PROMPT || fidoSnap.seq != fidoDrawnSeq)) {
    if (currentMode != MODE_FIDO_PROMPT) fidoReturnMode = currentMode;
    currentMode = MODE_FIDO_PROMPT;
    fidoDrawnSeq = fidoSnap.seq;
    lastDrawnFidoSec = -1;
    recordActivity();
    wakeOled();
    lastDrawnMode = (int)MODE_FIDO_PROMPT;
    u8g2.clearBuffer();
    drawFidoPrompt(fidoSnap);
    u8g2.sendBuffer();
    oledDirty = false;
    feedback(80, 0x00AAFF);
    fidoPromptReadyMs = millis();
    fidoWaitRelease = (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW ||
                       digitalRead(PIN_K3) == LOW || digitalRead(PIN_K4) == LOW);
  }

  if (currentMode == MODE_FIDO_PROMPT) {
    if (!fidoSnap.active) {
      currentMode = pinLocked ? MODE_PIN_LOCKED : fidoReturnMode;
      lastDrawnMode = -1;
      markOledDirty();
      return;
    }
    uint32_t nowFidoMs = static_cast<uint32_t>(millis());
    int32_t remFidoMs = static_cast<int32_t>(fidoSnap.deadlineMs - nowFidoMs);
    int curFidoSec = (remFidoMs > 0) ? static_cast<int>((remFidoMs + 999L) / 1000L) : 0;
    if (oledDirty || lastDrawnMode != (int)MODE_FIDO_PROMPT || curFidoSec != lastDrawnFidoSec) {
      lastDrawnMode = (int)MODE_FIDO_PROMPT;
      lastDrawnFidoSec = curFidoSec;
      u8g2.clearBuffer();
      drawFidoPrompt(fidoSnap);
      u8g2.sendBuffer();
      oledDirty = false;
    }
    bool anyDown = (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW ||
                    digitalRead(PIN_K3) == LOW || digitalRead(PIN_K4) == LOW);
    if (fidoWaitRelease) {
      if (!anyDown) fidoWaitRelease = false;
      delay(15);
      return;
    }
    if ((unsigned long)(millis() - fidoPromptReadyMs) < 350UL) {
      if (digitalRead(PIN_K4) == LOW) {
        while (digitalRead(PIN_K4) == LOW) delay(10);
        delay(20);
        submitFidoPromptResult(fidoDrawnSeq, 1);
        currentMode = fidoReturnMode;
        lastDrawnMode = -1;
        markOledDirty();
        feedback(80, 0xFF0000);
        return;
      }
      if (anyDown) fidoWaitRelease = true;
      delay(15);
      return;
    }
    ButtonEvt e = getButton();
    if (e.val != KEY_VAL_NONE) recordActivity();
    if (e.val == '3' || e.val == 'C') {
      if (submitFidoPromptResult(fidoDrawnSeq, 0)) {
        currentMode = fidoReturnMode;
        lastDrawnMode = -1;
        markOledDirty();
        feedback(80, 0x00FF00);
      }
      return;
    }
    if (e.val == KEY_VAL_DEL || e.val == KEY_VAL_BACK) {
      if (submitFidoPromptResult(fidoDrawnSeq, 1)) {
        currentMode = fidoReturnMode;
        lastDrawnMode = -1;
        markOledDirty();
        feedback(80, 0xFF0000);
      }
      return;
    }
    delay(15);
    return;
  }

  // ── BLE Secure Connections 配對確認攔截 ──
  bool canPromptBle = canRunBleKbd() && !isFidoPromptActive() && !g_webUsbPromptActive &&
                      (currentMode == MODE_BROWSE || currentMode == MODE_SYS_MENU ||
                       currentMode == MODE_BLE_PAIR_PROMPT);
  skeyBleKbdSetPairAllowed(canPromptBle);
  if (!canPromptBle) {
    skeyBleKbdCancelPairPrompt(false);
  }
  static SystemMode bleReturnMode = MODE_BROWSE;
  static uint32_t bleDrawnSeq = 0;
  static int lastDrawnBleSec = -1;
  static unsigned long blePromptReadyMs = 0;
  static bool bleWaitRelease = false;
  BlePairPromptSnapshot bleSnap;
  skeyBleKbdSnapshotPairPrompt(bleSnap);
  if (canPromptBle && bleSnap.active &&
      (currentMode != MODE_BLE_PAIR_PROMPT || bleSnap.seq != bleDrawnSeq)) {
    if (currentMode != MODE_BLE_PAIR_PROMPT) bleReturnMode = currentMode;
    currentMode = MODE_BLE_PAIR_PROMPT;
    bleDrawnSeq = bleSnap.seq;
    lastDrawnBleSec = -1;
    recordActivity();
    wakeOled();
    lastDrawnMode = (int)MODE_BLE_PAIR_PROMPT;
    u8g2.clearBuffer();
    drawBlePairPrompt(bleSnap);
    u8g2.sendBuffer();
    oledDirty = false;
    feedback(80, 0x0088FF);
    blePromptReadyMs = millis();
    bleWaitRelease = (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW ||
                      digitalRead(PIN_K3) == LOW || digitalRead(PIN_K4) == LOW);
  }

  if (currentMode == MODE_BLE_PAIR_PROMPT) {
    if (!bleSnap.active) {
      currentMode = bleReturnMode;
      lastDrawnMode = -1;
      markOledDirty();
      return;
    }
    uint32_t nowBleMs = static_cast<uint32_t>(millis());
    int32_t remBleMs = static_cast<int32_t>(bleSnap.deadlineMs - nowBleMs);
    if (!bleSnap.needConfirm && remBleMs <= 0) {
      skeyBleKbdCancelPairPrompt(true);
      currentMode = bleReturnMode;
      lastDrawnMode = -1;
      markOledDirty();
      return;
    }
    int curBleSec = (remBleMs > 0) ? static_cast<int>((remBleMs + 999L) / 1000L) : 0;
    if (oledDirty || lastDrawnMode != (int)MODE_BLE_PAIR_PROMPT || curBleSec != lastDrawnBleSec) {
      lastDrawnMode = (int)MODE_BLE_PAIR_PROMPT;
      lastDrawnBleSec = curBleSec;
      u8g2.clearBuffer();
      drawBlePairPrompt(bleSnap);
      u8g2.sendBuffer();
      oledDirty = false;
    }
    bool anyDown = (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW ||
                    digitalRead(PIN_K3) == LOW || digitalRead(PIN_K4) == LOW);
    if (bleWaitRelease) {
      if (!anyDown) bleWaitRelease = false;
      delay(15);
      return;
    }
    if ((unsigned long)(millis() - blePromptReadyMs) < 350UL) {
      if (anyDown) bleWaitRelease = true;
      delay(15);
      return;
    }
    ButtonEvt e = getButton();
    if (e.val != KEY_VAL_NONE) recordActivity();
    if (bleSnap.needConfirm && (e.val == '3' || e.val == 'C')) {
      if (skeyBleKbdSubmitPairDecision(bleDrawnSeq, true)) {
        currentMode = bleReturnMode;
        lastDrawnMode = -1;
        markOledDirty();
        feedback(80, 0x00FF00);
      }
      return;
    }
    if (e.val == KEY_VAL_DEL || e.val == KEY_VAL_BACK) {
      skeyBleKbdSubmitPairDecision(bleDrawnSeq, false);
      skeyBleKbdCancelPairPrompt(true);
      currentMode = bleReturnMode;
      lastDrawnMode = -1;
      markOledDirty();
      feedback(80, 0xFF0000);
      return;
    }
    delay(15);
    return;
  }

  ButtonEvt e = getButton();
  if (e.val != KEY_VAL_NONE) {
    recordActivity();
    if (oledAsleep) {
      wakeOled();
      e.val = KEY_VAL_NONE; // 首鍵僅喚醒螢幕，避免誤觸操作
    }
  }

  // ── 全域鎖定檢查（溢出安全）──────────────────────────────────
  unsigned long now_ms = millis();
  bool pinTimeLocked = isLockActive(pinLockUntil, now_ms);
  bool rcTimeLocked  = isLockActive(rcLockUntil, now_ms);

  if (!pinTimeLocked && pinLockUntil != 0) {
    pinLockUntil = 0;
    pinLockEndEpoch = 0;
    saveFailCounts();
    if (canRunBleKbd() && !skeyBleKbdIsRunning()) {
      skeyBleKbdStart();
    }
    markOledDirty();
  }
  if (!rcTimeLocked && rcLockUntil != 0) {
    rcLockUntil = 0;
    rcLockEndEpoch = 0;
    saveFailCounts();
    markOledDirty();
  }

  bool inRecoveryResetFlow = pendingRecoveryReset &&
      (currentMode == MODE_SET_PIN || currentMode == MODE_SET_PIN_CONF);

  // ── 永久鎖定畫面（保留進入 MODE_RECOVERY_INPUT 的路徑）────────
  if ((pinLocked && currentMode != MODE_RECOVERY_INPUT &&
       currentMode != MODE_RC_WIPE && !inRecoveryResetFlow) ||
      currentMode == MODE_PIN_LOCKED) {
    if (webServerRunning) { delay(150); stopWebServer(); }
    currentMode = MODE_PIN_LOCKED;
    if (e.val == 'C') {
      currentMode = MODE_RECOVERY_INPUT;
      skey::secureZero(rcBuf, sizeof(rcBuf)); rcBufIdx = 0;
      pinLastCharTime = 0; pinInputStart = millis();
      lastDrawnMode = -1;
      markOledDirty();
      return;
    }
    if (!oledAsleep && (millis() - lastActivityMs) >= OLED_SLEEP_MS) {
      sleepOled();
    }
    if (!oledAsleep && (oledDirty || lastDrawnMode != (int)MODE_PIN_LOCKED)) {
      lastDrawnMode = (int)MODE_PIN_LOCKED;
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      u8g2.drawStr(8, 18, "DEVICE LOCKED");
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(4, 34, "Too many wrong PINs");
      u8g2.drawStr(4, 48, "Use Recovery Code");
      u8g2.drawStr(4, 62, "K3-hold: Enter RC");
      u8g2.sendBuffer();
      oledDirty = false;
    }
    delay(20);
    return;
  }

  // ── PIN 時間鎖定畫面 ──────────────────────────────────────────
  if (pinTimeLocked && currentMode != MODE_RECOVERY_INPUT &&
      currentMode != MODE_CONFIG && currentMode != MODE_WEB_CONNECTED &&
      !inRecoveryResetFlow) {
    if (e.val == 'C') {
      currentMode = MODE_RECOVERY_INPUT;
      skey::secureZero(rcBuf, sizeof(rcBuf)); rcBufIdx = 0;
      pinLastCharTime = 0; pinInputStart = millis();
      lastDrawnMode = -1;
      markOledDirty();
      return;
    }
    if (!oledAsleep && (millis() - lastActivityMs) >= OLED_SLEEP_MS) {
      sleepOled();
    }
    uint32_t rem = remainingLockSeconds(pinLockUntil, now_ms);
    if (!oledAsleep &&
        (oledDirty || lastDrawnMode != SCREEN_PIN_TIME_LOCKED || rem != lastDrawnLockRem)) {
      lastDrawnMode = SCREEN_PIN_TIME_LOCKED;
      lastDrawnLockRem = rem;
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      char buf[28]; snprintf(buf, sizeof(buf), "Locked %lus", (unsigned long)rem);
      int bw = u8g2.getStrWidth(buf);
      u8g2.drawStr((128 - bw) / 2, 28, buf);
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(8, 42, "Too many wrong PINs");
      u8g2.drawStr(4, 56, "K3-hold: Recovery Code");
      u8g2.sendBuffer();
      oledDirty = false;
    }
    delay(50);
    return;
  }

  // ── Recovery Code 時間鎖定畫面 ────────────────────────────────
  if (rcTimeLocked && currentMode == MODE_RECOVERY_INPUT) {
    if (e.val == KEY_VAL_BACK) {
      skey::secureZero(rcBuf, sizeof(rcBuf)); rcBufIdx = 0;
      currentMode = pinLocked ? MODE_PIN_LOCKED : MODE_BROWSE;
      lastDrawnMode = -1;
      markOledDirty();
      return;
    }
    if (!oledAsleep && (millis() - lastActivityMs) >= OLED_SLEEP_MS) {
      sleepOled();
    }
    uint32_t rem = remainingLockSeconds(rcLockUntil, now_ms);
    if (!oledAsleep &&
        (oledDirty || lastDrawnMode != SCREEN_RC_TIME_LOCKED || rem != lastDrawnLockRem)) {
      lastDrawnMode = SCREEN_RC_TIME_LOCKED;
      lastDrawnLockRem = rem;
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      char buf[28]; snprintf(buf, sizeof(buf), "RC Locked %lus", (unsigned long)rem);
      int bw = u8g2.getStrWidth(buf);
      u8g2.drawStr((128 - bw) / 2, 28, buf);
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(24, 54, "K4-hold: Back");
      u8g2.sendBuffer();
      oledDirty = false;
    }
    delay(50);
    return;
  }

  // ── PIN / Recovery 輸入超時 ───────────────────────────────────
  bool inPinMode = (currentMode == MODE_PIN_VERIFY   ||
                    currentMode == MODE_PIN_SETTING  ||
                    currentMode == MODE_FACTORY_PIN  ||
                    currentMode == MODE_BKPOL_PIN    ||
                    currentMode == MODE_PIN_NEW      ||
                    currentMode == MODE_PIN_CONFIRM  ||
                    currentMode == MODE_RECOVERY_INPUT);
  if (inPinMode && (millis() - pinInputStart) > PIN_TIMEOUT_MS) {
    feedback(200, 0xFF6600);
    currentMode = pinLocked ? MODE_PIN_LOCKED : MODE_BROWSE;
    clearPinBuf();
    skey::secureZero(pinNewBuf, sizeof(pinNewBuf));
    skey::secureZero(rcBuf, sizeof(rcBuf)); rcBufIdx = 0;
    lastDrawnMode = -1;
    markOledDirty();
    return;
  }

  if (currentMode == MODE_FILL_DONE) {
    if ((millis() - fillDoneTime) > FILL_DONE_MS || e.val != KEY_VAL_NONE) {
      currentMode = MODE_BROWSE;
      markOledDirty();
    }
  }

  // ════════════════════════════════════════════════════════════
  switch (currentMode) {

  case MODE_FIRST_BOOT:
    if (s_recoveryCode.isEmpty()) {
      s_recoveryCode = generateRecoveryCode();
      s_rcShown = true;
      markOledDirty();
    } else if (s_rcShown && e.val != KEY_VAL_NONE) {
      setNewRecoveryHash(s_recoveryCode);
      zeroString(s_recoveryCode);
      currentMode = MODE_SET_PIN;
      clearPinBuf();
    }
    break;

  case MODE_SET_PIN:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val);
    } else if (e.val == KEY_VAL_DEL) {
      pinBufDelChar();
    } else if (e.val == KEY_VAL_BACK) {
      if (!cfg.isInitialized) {
        s_recoveryCode = generateRecoveryCode();
        s_rcShown = true;
        currentMode = MODE_FIRST_BOOT;
      } else if (pendingRecoveryReset) {
        pendingRecoveryReset = false;
        currentMode = pinLocked ? MODE_PIN_LOCKED : MODE_BROWSE;
      } else {
        currentMode = MODE_BROWSE;
      }
      clearPinBuf();
    }
    if (pinBufIdx == PIN_LEN) {
      strncpy(pinNewBuf, pinBuf, PIN_LEN); pinNewBuf[PIN_LEN] = '\0';
      currentMode = MODE_SET_PIN_CONF;
      clearPinBuf();
    }
    break;

  case MODE_SET_PIN_CONF:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val);
    } else if (e.val == KEY_VAL_DEL) {
      pinBufDelChar();
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_SET_PIN;
      clearPinBuf();
      skey::secureZero(pinNewBuf, sizeof(pinNewBuf));
    }
    if (pinBufIdx == PIN_LEN) {
      if (strncmp(pinBuf, pinNewBuf, PIN_LEN) == 0) {
        if (commitNewPin(pinBuf, true)) {
          pendingRecoveryReset = false;
          notePinSuccess();
          invalidateWebSession();
          invalidateWebUsbSession();
          recordActivity();
          feedback(300, 0x00FF00);
          currentMode = MODE_BROWSE;
        } else {
          feedback(500, 0xFF0000);
          currentMode = MODE_SET_PIN;
        }
      } else {
        feedback(500, 0xFF0000);
        currentMode = MODE_SET_PIN;
      }
      clearPinBuf();
      skey::secureZero(pinNewBuf, sizeof(pinNewBuf));
    }
    break;

  case MODE_RECOVERY_INPUT:
    if (isPinChar(e.val)) {
      if (rcBufIdx < RECOVERY_LEN) {
        rcBuf[rcBufIdx++] = (char)e.val;
        rcBuf[rcBufIdx] = '\0';
        pinLastCharTime = nonZeroMs(millis());
        pinInputStart = pinLastCharTime;
        feedback(20, 0);
      }
    } else if (e.val == KEY_VAL_DEL && rcBufIdx > 0) {
      rcBuf[--rcBufIdx] = '\0';
      pinLastCharTime = 0;
      pinInputStart = millis();
      feedback(20, 0);
    } else if (e.val == KEY_VAL_BACK) {
      skey::secureZero(rcBuf, sizeof(rcBuf)); rcBufIdx = 0;
      currentMode = pinLocked ? MODE_PIN_LOCKED : MODE_BROWSE;
    }
    if (rcBufIdx == RECOVERY_LEN) {
      String rcStr(rcBuf);
      ScopedStringWipe wipeRcStr{rcStr};
      skey::secureZero(rcBuf, sizeof(rcBuf)); rcBufIdx = 0; pinLastCharTime = 0;
      bool rcOk = verifyRecoveryString(rcStr);
      if (rcOk) {
        clearRcFailCounts();
        pendingRecoveryReset = true;
        currentMode = MODE_SET_PIN;
        clearPinBuf();
        markOledDirty();
        feedback(300, 0x00FF00);
      } else {
        noteRcFailure();
        if (rcWipePending) currentMode = MODE_RC_WIPE;
        feedback(500, 0xFF0000);
      }
    }
    break;

  case MODE_BROWSE:
    if (e.val == KEY_VAL_COMBO) {
      sysMenuSel = 0; sysMenuEditing = false;
      currentMode = MODE_SYS_MENU;
      feedback(60, 0x00FFFF);
    } else if (e.val == '1') {
      if ((int)accounts.size() > 1) {
        currentAccIdx = (currentAccIdx - 1 + (int)accounts.size()) % (int)accounts.size();
        feedback(30, 0);
      }
    } else if (e.val == '2') {
      if ((int)accounts.size() > 1) {
        currentAccIdx = (currentAccIdx + 1) % (int)accounts.size();
        feedback(30, 0);
      }
    } else if (e.val == '3' || e.val == 'C') {
      if (cfg.usbMode == USB_MODE_FIDO_ONLY && !isBleAutoTypeActive()) {
        feedback(200, 0xFF6600);
      } else if (accounts.empty()) {
        feedback(200, 0xFF6600);
      } else {
        fillMenuSel = 0;
        if (cfg.usbMode == USB_MODE_FIDO_ONLY) activeFillOverBle = true;
        else if (!isUsbAutoTypeAvailable() && isBleAutoTypeActive()) activeFillOverBle = true;
        else activeFillOverBle = false;
        currentMode = MODE_FILL_MENU;
        feedback(60, 0x0000FF);
      }
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_CONFIG;
      startWebServer();
      feedback(100, 0x00FF00);
    }
    break;

  case MODE_FILL_MENU:
    if (e.val == '1') fillMenuSel = (fillMenuSel - 1 + FILL_MENU_COUNT) % FILL_MENU_COUNT;
    else if (e.val == '2') fillMenuSel = (fillMenuSel + 1) % FILL_MENU_COUNT;
    else if (e.val == KEY_VAL_DEL && cfg.usbMode != USB_MODE_FIDO_ONLY &&
             (activeFillOverBle || isBleAutoTypeActive())) {
      activeFillOverBle = !activeFillOverBle;
      markOledDirty();
      feedback(20, 0);
    } else if (e.val == '3') {
      activeFill = (FillMode)fillMenuSel;
      currentMode = MODE_PIN_VERIFY;
      clearPinBuf();
      feedback(60, 0x0000FF);
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_BROWSE;
    }
    break;

  case MODE_PIN_VERIFY:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val); feedback(20, 0);
    } else if (e.val == KEY_VAL_DEL) {
      pinBufDelChar();
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_FILL_MENU; clearPinBuf(); break;
    }
    if (pinBufIdx == PIN_LEN) {
      if (verifyPin()) {
        notePinSuccess(); feedback(200, 0x00FF00);
        const char* modeNames[4] = {"Password", "Acct+PW(Ent)", "Acct+PW(Tab)", "TOTP"};
        fillDoneMode = modeNames[(int)activeFill];
        fillDoneLabel = "";
        bool fillOk = false;
        if (!accounts.empty() && currentAccIdx >= 0 && currentAccIdx < (int)accounts.size()) {
          Account& acc = accounts[currentAccIdx];
          fillDoneLabel = decrypt(acc.lb);
          const bool overBle = activeFillOverBle;
          bool transportOk = overBle ? isBleAutoTypeActive() : isUsbAutoTypeAvailable();
          if (!transportOk) {
            feedback(200, 0xFF0000);
            fillOk = false;
          } else switch (activeFill) {
            case FILL_PW_ONLY: {
              String pw = decrypt(acc.pw);
              ScopedStringWipe wipePw{pw};
              if (!pw.isEmpty() &&
                  sendStringReliable(pw, KBD_CHAR_DELAY_MS, overBle) &&
                  sendHidKeyTap(0, HID_KEY_ENTER, KBD_CHAR_DELAY_MS, overBle)) {
                fillOk = true;
              } else {
                feedback(200, 0xFF0000);
              }
              break;
            }
            case FILL_AC_PW_ENTER: {
              String un = decrypt(acc.un);
              String pw = decrypt(acc.pw);
              ScopedStringWipe wipeUn{un};
              ScopedStringWipe wipePw{pw};
              if (!un.isEmpty() && !pw.isEmpty() &&
                  skey::isPrintableAscii(std::string(un.c_str())) &&
                  skey::isPrintableAscii(std::string(pw.c_str())) &&
                  sendStringReliable(un, KBD_CHAR_DELAY_MS, overBle) &&
                  sendHidKeyTap(0, HID_KEY_ENTER, 0, overBle)) {
                delay(KBD_ENTER_DELAY_MS);
                if (sendStringReliable(pw, KBD_CHAR_DELAY_MS, overBle) &&
                    sendHidKeyTap(0, HID_KEY_ENTER, KBD_CHAR_DELAY_MS, overBle)) {
                  fillOk = true;
                } else {
                  feedback(200, 0xFF0000);
                }
              } else {
                feedback(200, 0xFF0000);
              }
              break;
            }
            case FILL_AC_PW_TAB: {
              String un = decrypt(acc.un);
              String pw = decrypt(acc.pw);
              ScopedStringWipe wipeUn{un};
              ScopedStringWipe wipePw{pw};
              if (!un.isEmpty() && !pw.isEmpty() &&
                  skey::isPrintableAscii(std::string(un.c_str())) &&
                  skey::isPrintableAscii(std::string(pw.c_str())) &&
                  sendStringReliable(un, KBD_CHAR_DELAY_MS, overBle) &&
                  sendHidKeyTap(0, HID_KEY_TAB, 0, overBle)) {
                delay(KBD_TAB_DELAY_MS);
                if (sendStringReliable(pw, KBD_CHAR_DELAY_MS, overBle) &&
                    sendHidKeyTap(0, HID_KEY_ENTER, KBD_CHAR_DELAY_MS, overBle)) {
                  fillOk = true;
                } else {
                  feedback(200, 0xFF0000);
                }
              } else {
                feedback(200, 0xFF0000);
              }
              break;
            }
            case FILL_TOTP: {
              String sc = decrypt(acc.sc);
              ScopedStringWipe wipeSc{sc};
              String code;
              ScopedStringWipe wipeCode{code};
              uint32_t ep = rtcEpochNow(true);
              bool ok = (ep > 0) && makeTotpCode(sc, ep, code);
              if (ok &&
                  sendTotpReliable(code, KBD_TOTP_CHAR_DELAY_MS, overBle) &&
                  sendHidKeyTap(0, HID_KEY_ENTER, KBD_CHAR_DELAY_MS, overBle)) {
                fillOk = true;
              } else {
                feedback(200, 0xFF0000);
              }
              break;
            }
          }
        }
        if (fillOk) {
          fillDoneTime = millis();
          currentMode = MODE_FILL_DONE;
        } else {
          currentMode = MODE_BROWSE;
        }
      } else {
        notePinFailure();
        if (pinLocked) currentMode = MODE_PIN_LOCKED;
        else feedback(500, 0xFF0000);
      }
      clearPinBuf();
    }
    break;

  case MODE_FILL_DONE:
    break;

  case MODE_SYS_MENU:
    if (!sysMenuEditing) {
      if (e.val == '1') sysMenuSel = (sysMenuSel - 1 + SYS_MENU_COUNT) % SYS_MENU_COUNT;
      else if (e.val == '2') sysMenuSel = (sysMenuSel + 1) % SYS_MENU_COUNT;
      else if (e.val == '3') {
        if (sysMenuSel == 0) { sysMenuEditing = true; sysEditBackupVal = cfg.brightness; }
        else if (sysMenuSel == 1) { sysMenuEditing = true; sysEditBackupVal = cfg.vibration; }
        else if (sysMenuSel == 2) { sysMenuEditing = true; sysEditBackupVal = cfg.usbMode; }
        else if (sysMenuSel == 3) { sysMenuEditing = true; sysEditBackupVal = cfg.webUsbNotify ? 1 : 0; }
        else if (sysMenuSel == 4) { sysMenuEditing = true; sysEditBackupVal = cfg.apFixedMode ? 1 : 0; }
        else if (sysMenuSel == 5) { sysMenuEditing = true; sysEditBackupVal = cfg.bleKbdEnabled ? 1 : 0; }
        else if (sysMenuSel == 6) {
          int bc = skeyBleKbdBondCount();
          if (!cfg.bleKbdEnabled || !skeyBleKbdIsRunning() ||
              bc < 0 || bc >= CONFIG_BT_NIMBLE_MAX_BONDS) {
            feedback(120, 0xFF0000);
          } else {
            pendingSysPinAction = SYS_PIN_BLE_PAIR;
            pendingSysPinTarget = 1;
            currentMode = MODE_BKPOL_PIN;
            clearPinBuf();
            feedback(60, 0x00AAFF);
          }
        }
        else if (sysMenuSel == 7) {
          pendingSysPinAction = SYS_PIN_BLE_CLEAR;
          pendingSysPinTarget = 1;
          currentMode = MODE_BKPOL_PIN;
          clearPinBuf();
          feedback(60, 0x00AAFF);
        }
        else if (sysMenuSel == 8) {
          passkeySel = 0;
          currentMode = MODE_PASSKEY_LIST;
          feedback(40, 0);
        }
        else if (sysMenuSel == 9) {
          if (g_fidoStore.residentKeyCount() > 0) {
            feedback(80, 0xFF0000); // 需先 Reset 清空 Passkeys 才可切換備份策略
          } else {
            sysMenuEditing = true;
            sysEditBackupVal = static_cast<uint8_t>(g_fidoStore.getBackupPolicy());
          }
        }
        else if (sysMenuSel == 10) {
          currentMode = MODE_RECOVERY_INPUT;
          skey::secureZero(rcBuf, sizeof(rcBuf)); rcBufIdx = 0;
          pinLastCharTime = 0; pinInputStart = millis();
        }
        else if (sysMenuSel == 11) { currentMode = MODE_PIN_SETTING; clearPinBuf(); }
        else if (sysMenuSel == 12) { currentMode = MODE_FACTORY_PIN; clearPinBuf(); }
      } else if (e.val == KEY_VAL_BACK) {
        currentMode = MODE_BROWSE;
      }
    } else if (sysMenuSel == 3) {
      if (e.val == '1' || e.val == '2') {
        cfg.webUsbNotify = !cfg.webUsbNotify;
        feedback(20, 0);
      } else if (e.val == '3') {
        if ((cfg.webUsbNotify ? 1 : 0) != sysEditBackupVal) {
          if (!saveConfig()) {
            cfg.webUsbNotify = (sysEditBackupVal != 0);
            sysMenuEditing = false;
            feedback(300, 0xFF0000);
            break;
          }
          skeyWebUsbSetLandingEnabled(cfg.webUsbNotify);
        }
        sysMenuEditing = false;
        feedback(100, 0x00FF00);
      } else if (e.val == KEY_VAL_BACK) {
        cfg.webUsbNotify = (sysEditBackupVal != 0);
        sysMenuEditing = false;
        feedback(50, 0xFF6600);
      }
    } else if (sysMenuSel == 4) {
      if (e.val == '1' || e.val == '2') {
        sysEditBackupVal = (sysEditBackupVal == 1) ? 0 : 1;
        feedback(20, 0);
      } else if (e.val == '3') {
        bool wantFixed = (sysEditBackupVal == 1);
        if (wantFixed == cfg.apFixedMode) {
          sysMenuEditing = false;
          feedback(60, 0x00FF00);
        } else {
          pendingSysPinAction = SYS_PIN_AP_PASS;
          pendingSysPinTarget = sysEditBackupVal;
          sysMenuEditing = false;
          currentMode = MODE_BKPOL_PIN;
          clearPinBuf();
          feedback(60, 0x00AAFF);
        }
      } else if (e.val == KEY_VAL_BACK) {
        sysMenuEditing = false;
        feedback(50, 0xFF6600);
      }
    } else if (sysMenuSel == 5) {
      if (e.val == '1' || e.val == '2') {
        sysEditBackupVal = (sysEditBackupVal == 1) ? 0 : 1;
        feedback(20, 0);
      } else if (e.val == '3') {
        bool wantOn = (sysEditBackupVal == 1);
        if (wantOn == cfg.bleKbdEnabled) {
          sysMenuEditing = false;
          feedback(60, 0x00FF00);
        } else {
          pendingSysPinAction = SYS_PIN_BLE_KBD;
          pendingSysPinTarget = sysEditBackupVal;
          sysMenuEditing = false;
          currentMode = MODE_BKPOL_PIN;
          clearPinBuf();
          feedback(60, 0x00AAFF);
        }
      } else if (e.val == KEY_VAL_BACK) {
        sysMenuEditing = false;
        feedback(50, 0xFF6600);
      }
    } else if (sysMenuSel == 9) {
      if (e.val == '1' || e.val == '2') {
        sysEditBackupVal = (sysEditBackupVal == 1) ? 0 : 1;
        feedback(20, 0);
      } else if (e.val == '3') {
        auto target = (sysEditBackupVal == 1)
                          ? skey::fido::BackupPolicy::EXPORTABLE_SEED
                          : skey::fido::BackupPolicy::HARDWARE_BOUND;
        if (target == g_fidoStore.getBackupPolicy()) {
          sysMenuEditing = false;
          feedback(60, 0x00FF00);
        } else {
          pendingSysPinAction = SYS_PIN_BKPOL;
          pendingSysPinTarget = static_cast<uint8_t>(target);
          sysMenuEditing = false;
          currentMode = MODE_BKPOL_PIN;
          clearPinBuf();
          feedback(60, 0x00AAFF);
        }
      } else if (e.val == KEY_VAL_BACK) {
        sysMenuEditing = false;
        feedback(50, 0xFF6600);
      }
    } else if (sysMenuSel == 2) {
      if (e.val == '1' || e.val == '2') {
        cfg.usbMode = (cfg.usbMode == USB_MODE_FIDO_ONLY)
                          ? (uint8_t)USB_MODE_HYBRID
                          : (uint8_t)USB_MODE_FIDO_ONLY;
        feedback(20, 0);
      } else if (e.val == '3') {
        if (cfg.usbMode == sysEditBackupVal) {
          sysMenuEditing = false;
          feedback(60, 0x00FF00);
        } else {
          uint8_t wantMode = cfg.usbMode;
          cfg.usbMode = sysEditBackupVal; // restore until PIN succeeds
          pendingSysPinAction = SYS_PIN_USB_MODE;
          pendingSysPinTarget = wantMode;
          sysMenuEditing = false;
          currentMode = MODE_BKPOL_PIN;
          clearPinBuf();
          feedback(60, 0x00AAFF);
        }
      } else if (e.val == KEY_VAL_BACK) {
        cfg.usbMode = sysEditBackupVal;
        sysMenuEditing = false;
        feedback(50, 0xFF6600);
      }
    } else {
      uint8_t& val = (sysMenuSel == 0) ? cfg.brightness : cfg.vibration;
      if (e.val == '1' && val < BRIGHT_LEVELS - 1) {
        val++; if (sysMenuSel == 0) applyBrightness(); feedback(20, 0);
      } else if (e.val == '2' && val > 0) {
        val--; if (sysMenuSel == 0) applyBrightness(); feedback(20, 0);
      } else if (e.val == '3') {
        if (val != sysEditBackupVal) {
          if (!saveConfig()) {
            val = sysEditBackupVal;
            if (sysMenuSel == 0) applyBrightness();
            sysMenuEditing = false;
            feedback(300, 0xFF0000);
            break;
          }
        }
        sysMenuEditing = false;
        feedback(100, 0x00FF00);
      } else if (e.val == KEY_VAL_BACK) {
        if (sysMenuSel == 0) { cfg.brightness = sysEditBackupVal; applyBrightness(); }
        else cfg.vibration = sysEditBackupVal;
        sysMenuEditing = false; feedback(50, 0xFF6600);
      }
    }
    break;

  case MODE_PIN_SETTING:
    if (isPinChar(e.val)) { pinBufAddChar((char)e.val); }
    else if (e.val == KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val == KEY_VAL_BACK) { currentMode = MODE_SYS_MENU; clearPinBuf(); break; }
    if (pinBufIdx == PIN_LEN) {
      if (verifyPin()) {
        notePinSuccess();
        currentMode = MODE_PIN_NEW; clearPinBuf(); feedback(100, 0x00FF00);
      } else {
        notePinFailure();
        if (pinLocked) currentMode = MODE_PIN_LOCKED;
        else feedback(500, 0xFF0000);
        clearPinBuf();
      }
    }
    break;

  case MODE_PIN_NEW:
    if (isPinChar(e.val)) { pinBufAddChar((char)e.val); }
    else if (e.val == KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val == KEY_VAL_BACK) { currentMode = MODE_SYS_MENU; clearPinBuf(); break; }
    if (pinBufIdx == PIN_LEN) {
      strncpy(pinNewBuf, pinBuf, PIN_LEN); pinNewBuf[PIN_LEN] = '\0';
      currentMode = MODE_PIN_CONFIRM; clearPinBuf();
    }
    break;

  case MODE_PIN_CONFIRM:
    if (isPinChar(e.val)) { pinBufAddChar((char)e.val); }
    else if (e.val == KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val == KEY_VAL_BACK) { currentMode = MODE_PIN_NEW; clearPinBuf(); skey::secureZero(pinNewBuf, sizeof(pinNewBuf)); break; }
    if (pinBufIdx == PIN_LEN) {
      if (strncmp(pinBuf, pinNewBuf, PIN_LEN) == 0) {
        if (commitNewPin(pinBuf, false)) {
          notePinSuccess();
          invalidateWebSession();
          invalidateWebUsbSession();
          recordActivity();
          feedback(300, 0x00FF00);
          currentMode = MODE_BROWSE;
        } else {
          feedback(500, 0xFF0000);
          currentMode = MODE_PIN_NEW;
        }
      } else {
        feedback(500, 0xFF0000);
        currentMode = MODE_PIN_NEW;
      }
      clearPinBuf();
      skey::secureZero(pinNewBuf, sizeof(pinNewBuf));
    }
    break;

  case MODE_FACTORY_PIN:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val);
    } else if (e.val == KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val == KEY_VAL_BACK) { currentMode = MODE_SYS_MENU; clearPinBuf(); break; }
    if (pinBufIdx == PIN_LEN) {
      if (verifyPin()) {
        clearPinBuf();
        performFactoryWipe();
      } else {
        notePinFailure();
        if (pinLocked) currentMode = MODE_PIN_LOCKED;
        else { feedback(500, 0xFF0000); currentMode = MODE_SYS_MENU; }
      }
      clearPinBuf();
    }
    break;

  case MODE_BKPOL_PIN:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val);
    } else if (e.val == KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val == KEY_VAL_BACK) { currentMode = MODE_SYS_MENU; clearPinBuf(); break; }
    if (pinBufIdx == PIN_LEN) {
      if (verifyPin()) {
        notePinSuccess();
        clearPinBuf();
        if (pendingSysPinAction == SYS_PIN_BKPOL) {
          auto target = (pendingSysPinTarget == 1)
                            ? skey::fido::BackupPolicy::EXPORTABLE_SEED
                            : skey::fido::BackupPolicy::HARDWARE_BOUND;
          bool ok = g_fidoStore.setBackupPolicy(target);
          currentMode = MODE_SYS_MENU;
          feedback(ok ? 100 : 300, ok ? 0x00FF00 : 0xFF0000);
        } else if (pendingSysPinAction == SYS_PIN_AP_PASS) {
          bool wantFixed = (pendingSysPinTarget == 1);
          bool ok = true;
          if (wantFixed != cfg.apFixedMode) {
            if (wantFixed) {
              char savedPw[sizeof(wifiPassword)];
              memcpy(savedPw, wifiPassword, sizeof(savedPw));
              generateWifiPassword();
              String genPw(wifiPassword);
              memcpy(wifiPassword, savedPw, sizeof(wifiPassword));
              skey::secureZero(savedPw, sizeof(savedPw));
              ScopedStringWipe wg{genPw};
              ok = setFixedWifiPassword(genPw);
            } else {
              ok = clearFixedWifiPassword();
            }
          }
          currentMode = MODE_SYS_MENU;
          feedback(ok ? 100 : 300, ok ? 0x00FF00 : 0xFF0000);
        } else if (pendingSysPinAction == SYS_PIN_BLE_KBD) {
          bool wantOn = (pendingSysPinTarget == 1);
          bool ok = true;
          if (wantOn != cfg.bleKbdEnabled) {
            bool oldVal = cfg.bleKbdEnabled;
            cfg.bleKbdEnabled = wantOn;
            if (!saveConfig()) {
              cfg.bleKbdEnabled = oldVal;
              ok = false;
            } else if (wantOn) {
              ok = skeyBleKbdStart();
              if (ok) {
                int bc = skeyBleKbdBondCount();
                if (bc == 0) ok = skeyBleKbdOpenPairWindow(60000UL);
                else if (bc < 0) ok = false;
              }
              if (!ok) {
                skeyBleKbdStop();
                cfg.bleKbdEnabled = oldVal;
                if (!saveConfig()) showFatalError("BLE cfg rollback");
              }
            } else {
              skeyBleKbdStop();
            }
          }
          currentMode = MODE_SYS_MENU;
          feedback(ok ? 100 : 300, ok ? 0x00FF00 : 0xFF0000);
        } else if (pendingSysPinAction == SYS_PIN_BLE_PAIR) {
          bool ok = skeyBleKbdOpenPairWindow(60000UL);
          currentMode = MODE_SYS_MENU;
          feedback(ok ? 100 : 300, ok ? 0x00FF00 : 0xFF0000);
        } else if (pendingSysPinAction == SYS_PIN_BLE_CLEAR) {
          bool ok = skeyBleKbdClearBonds();
          currentMode = MODE_SYS_MENU;
          feedback(ok ? 120 : 300, ok ? 0x00FF00 : 0xFF0000);
        } else if (pendingSysPinAction == SYS_PIN_USB_MODE) {
          uint8_t prevMode = cfg.usbMode;
          cfg.usbMode = pendingSysPinTarget;
          if (!saveConfig()) {
            cfg.usbMode = prevMode;
            currentMode = MODE_SYS_MENU;
            feedback(300, 0xFF0000);
          } else {
            u8g2.clearBuffer();
            u8g2.setFont(u8g2_font_6x10_tf);
            u8g2.drawStr(14, 30, "Rebooting USB...");
            u8g2.drawStr(14, 46, (cfg.usbMode == USB_MODE_FIDO_ONLY) ? "Mode: FIDO-Only" : "Mode: Hybrid");
            u8g2.sendBuffer();
            feedback(200, 0x00FF00);
            delay(300);
            ESP.restart();
          }
        } else {
          currentMode = MODE_SYS_MENU;
        }
      } else {
        notePinFailure();
        clearPinBuf();
        if (pinLocked) currentMode = MODE_PIN_LOCKED;
        else { feedback(500, 0xFF0000); currentMode = MODE_SYS_MENU; }
      }
    }
    break;

  case MODE_PASSKEY_LIST: {
    int total = (int)g_fidoStore.residentKeyCount();
    if (e.val == '1' && total > 1) {
      passkeySel = (passkeySel - 1 + total) % total;
      feedback(20, 0);
    } else if (e.val == '2' && total > 1) {
      passkeySel = (passkeySel + 1) % total;
      feedback(20, 0);
    } else if (e.val == KEY_VAL_BACK) {
      currentMode = MODE_SYS_MENU;
    }
    break;
  }

  case MODE_CONFIG:
    if (e.val == '1' || e.val == '2') {
      configPage = (configPage == 0) ? 1 : 0;
      markOledDirty();
      feedback(20, 0);
    } else if (e.val == KEY_VAL_BACK) {
      stopWebServer();
      currentMode = MODE_BROWSE;
      feedback(100, 0xFF0000);
    }
    break;

  case MODE_WEB_CONNECTED:
    if (e.val == KEY_VAL_BACK) {
      stopWebServer();
      currentMode = MODE_BROWSE;
      feedback(100, 0xFF0000);
    }
    break;

  default:
    currentMode = MODE_BROWSE;
    break;
  }
  if (currentMode != MODE_BROWSE) {
    setFidoPromptAllowed(false);
  }
  if (currentMode != MODE_BROWSE && currentMode != MODE_SYS_MENU &&
      currentMode != MODE_BLE_PAIR_PROMPT) {
    skeyBleKbdSetPairAllowed(false);
  }

  // ── 繪製 ──────────────────────────────────────────────────────
  unsigned long sleepLimit = (currentMode == MODE_FIRST_BOOT)
      ? OLED_FIRST_BOOT_SLEEP_MS
      : OLED_SLEEP_MS;
  if (!oledAsleep && (millis() - lastActivityMs) >= sleepLimit) {
    sleepOled();
  }
  if (oledAsleep) {
    delay((currentMode == MODE_CONFIG || currentMode == MODE_WEB_CONNECTED) ? 2 : 20);
    return;
  }

  if (currentMode == MODE_BROWSE) {
    uint32_t nowUtc = rtcEpochNow();
    bool retryRtcZero = (nowUtc == 0) && ((millis() - lastBrowseRtcRetryMs) >= 1000UL);
    bool needRedraw = oledDirty ||
                      (lastDrawnMode != (int)MODE_BROWSE) ||
                      (lastDrawnAccIdx != currentAccIdx) ||
                      (e.val != KEY_VAL_NONE) ||
                      (nowUtc != lastBrowseDrawnEpoch) ||
                      retryRtcZero;
    if (!needRedraw) {
      delay(10);
      return;
    }
    if (nowUtc == 0) lastBrowseRtcRetryMs = millis();
    lastBrowseDrawnEpoch = nowUtc;
    lastDrawnMode = (int)MODE_BROWSE;
    lastDrawnAccIdx = currentAccIdx;
    u8g2.clearBuffer();
    drawBrowse(nowUtc);
    u8g2.sendBuffer();
    oledDirty = false;
    return;
  }

  bool isPinInputScreen = (currentMode == MODE_SET_PIN       ||
                           currentMode == MODE_SET_PIN_CONF  ||
                           currentMode == MODE_PIN_VERIFY    ||
                           currentMode == MODE_PIN_SETTING   ||
                           currentMode == MODE_PIN_NEW       ||
                           currentMode == MODE_PIN_CONFIRM   ||
                           currentMode == MODE_FACTORY_PIN   ||
                           currentMode == MODE_BKPOL_PIN     ||
                           currentMode == MODE_RECOVERY_INPUT);
  bool hasCountdown = isPinInputScreen &&
                      (currentMode != MODE_SET_PIN &&
                       currentMode != MODE_SET_PIN_CONF &&
                       currentMode != MODE_RECOVERY_INPUT);
  int curPinSec = -1;
  if (hasCountdown) {
    unsigned long elapsed = millis() - pinInputStart;
    curPinSec = (elapsed < PIN_TIMEOUT_MS) ? (int)((PIN_TIMEOUT_MS - elapsed) / 1000UL) : -1;
  }
  bool curCharVis = isPinInputScreen &&
                    (pinLastCharTime > 0) &&
                    ((millis() - pinLastCharTime) < PIN_CHAR_SHOW_MS);

  bool needRedraw = oledDirty ||
                    (lastDrawnMode != (int)currentMode) ||
                    (currentMode == MODE_CONFIG && configPage != lastDrawnConfigPage) ||
                    (e.val != KEY_VAL_NONE) ||
                    (hasCountdown && curPinSec != lastDrawnPinSec) ||
                    (isPinInputScreen && curCharVis != lastDrawnCharVis);
  if (!needRedraw) {
    delay((currentMode == MODE_CONFIG || currentMode == MODE_WEB_CONNECTED) ? 2 : 10);
    return;
  }

  lastDrawnMode = (int)currentMode;
  lastDrawnAccIdx = currentAccIdx;
  lastDrawnPinSec = curPinSec;
  lastDrawnCharVis = curCharVis;
  if (currentMode == MODE_CONFIG) lastDrawnConfigPage = configPage;

  u8g2.clearBuffer();
  switch (currentMode) {
    case MODE_FILL_MENU:      drawFillMenu();                                        break;
    case MODE_FILL_DONE:      drawFillDone();                                        break;
    case MODE_SYS_MENU:       drawSysMenu();                                         break;
    case MODE_PASSKEY_LIST:   drawPasskeyList();                                     break;
    case MODE_CONFIG:         drawConfig();                                          break;
    case MODE_WEB_CONNECTED:  drawWebConnected();                                    break;
    case MODE_FIRST_BOOT:     drawFirstBoot(s_recoveryCode);                         break;
    case MODE_SET_PIN:        drawPinInput("SET PIN",      true,  false, false);     break;
    case MODE_SET_PIN_CONF:   drawPinInput("CONFIRM PIN",  true,  false, false);     break;
    case MODE_PIN_VERIFY:     drawPinInput("VERIFY PIN",   true,  true,  true, activeFillOverBle ? "Output: BLE" : "Output: USB"); break;
    case MODE_PIN_SETTING:    drawPinInput("CURRENT PIN",  true,  true,  true);      break;
    case MODE_PIN_NEW:        drawPinInput("NEW PIN",      true,  true,  false);     break;
    case MODE_PIN_CONFIRM:    drawPinInput("CONFIRM NEW",  true,  true,  false);     break;
    case MODE_FACTORY_PIN:    drawPinInput("CONFIRM RST",  true,  true,  true);      break;
    case MODE_BKPOL_PIN:
      if (pendingSysPinAction == SYS_PIN_USB_MODE) {
        drawPinInput("USB MODE PIN", true, true, true,
                     (pendingSysPinTarget == USB_MODE_FIDO_ONLY) ? "Switch: FIDO-Only" : "Switch: Hybrid");
      } else if (pendingSysPinAction == SYS_PIN_AP_PASS) {
        drawPinInput("AP PASS PIN", true, true, true,
                     (pendingSysPinTarget == 1) ? "Switch: Fixed PW" : "Switch: Random PW");
      } else if (pendingSysPinAction == SYS_PIN_BLE_KBD) {
        drawPinInput("BLE KBD PIN", true, true, true,
                     (pendingSysPinTarget == 1) ? "Enable BLE KBD" : "Disable BLE KBD");
      } else if (pendingSysPinAction == SYS_PIN_BLE_PAIR) {
        drawPinInput("BLE PAIR PIN", true, true, true, "Open 60s Pair Window");
      } else if (pendingSysPinAction == SYS_PIN_BLE_CLEAR) {
        drawPinInput("BLE CLEAR PIN", true, true, true, "Wipes All BLE Bonds");
      } else {
        drawPinInput("FIDO RST PIN", true, true, true, "Wipes FIDO PIN+Keys");
      }
      break;
    case MODE_RECOVERY_INPUT: drawRecoveryInput();                                   break;
    default: break;
  }
  u8g2.sendBuffer();
  oledDirty = false;
}
