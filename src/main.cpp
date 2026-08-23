/*
 * SKey Pro v2.0.5
 * -------------------------------------------------------------------
 * [v2.0.4 安全升級]
 * S1.  PIN 改存 SHA-256(salt+PIN)，明文不落地
 * S2.  /set_time 加 Session 驗證與時間戳範圍檢查
 * S3.  AES 主密鑰移至 NVS（比 LittleFS 更難提取）
 * S4.  四層防護：PIN/RC 失敗計數持久化，遞增鎖定時間
 *      PIN 20次後永久鎖定，RC 50次後待確認清除
 *      millis()溢出安全寫法：(int32_t)(lockUntil - now) > 0
 *      NVS寫入節流：跨階時才寫（4→5/9→10/14→15/19→20/49→50）
 * S5.  HMAC-SHA256 完整性驗證，HKDF衍生獨立AES/HMAC子金鑰
 *      格式 v2：0x02+IV+密文+HMAC（舊 deviceMasterKey）
 *      格式 v3：0x03+IV+密文+HMAC（HKDF aesKey）
 *      開機自動升級 vault.json 至 v3 格式
 * S6.  Web改PIN需先驗證舊PIN，pinChangeSession獨立5分鐘過期
 * S7.  CSRF防護（session衍生token），/del改POST
 *      Cookie加SameSite=Strict
 * S8.  XSS Escape補完整（&優先處理）
 * S9.  TOTP Secret格式驗證（Base32字元集）
 * S10. Serial條件編譯（DEBUG_MODE）
 * S11. 儲存格式相容遷移、UTC TOTP 與本地時區顯示分離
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
#include "mbedtls/md.h"
#include "mbedtls/hkdf.h"
#include "esp_random.h"
#include <Preferences.h>

// ============================================================
// 硬體引腳
// ============================================================
#define PIN_SDA       9
#define PIN_SCL       10
#define PIN_K1        15
#define PIN_K2        16
#define PIN_K3        17
#define PIN_K4        18
#define PIN_MOTOR     13
#define PIN_RGB_LED   48

// ============================================================
// 系統常數
// ============================================================
#define LONG_PRESS_MS           600
#define COMBO_DETECT_MS         50
#define PIN_TIMEOUT_MS          30000
#define KBD_CHAR_DELAY_MS       10
#define KBD_TAB_DELAY_MS        1000
#define KBD_ENTER_DELAY_MS      4000
#define MAX_PIN_FAIL_PERM       20      // S4: 永久鎖定閾值
#define MAX_RC_FAIL_WIPE        50      // S4: RC失敗清除閾值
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
#define CONFIG_OLED_INTERVAL    500
#define PIN_CHANGE_SESS_MS      (5UL * 60UL * 1000UL)  // S6: 改PIN session 5分鐘

// S4: 跨階閾值陣列（寫NVS的時機）
static const int PIN_SAVE_THRESHOLDS[]  = {5, 10, 15, 20};
static const int RC_SAVE_THRESHOLDS[]   = {5, 10, 15, 20, 50};

static const uint8_t  BRIGHT_TABLE[BRIGHT_LEVELS] = {51, 102, 153, 204, 255};
static const uint16_t MOTOR_TABLE[BRIGHT_LEVELS]  = {20, 40, 70, 110, 160};

// S10: Serial 條件編譯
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
  MODE_FIRST_BOOT,
  MODE_SET_PIN,
  MODE_SET_PIN_CONF,
  MODE_RECOVERY_INPUT,
  MODE_CONFIG,
  MODE_WEB_CONNECTED,
  MODE_PIN_LOCKED,     // S4: PIN 20次永久鎖定
  MODE_RC_WIPE,        // S4: RC 50次待確認清除
};

enum FillMode {
  FILL_PW_ONLY,
  FILL_AC_PW_ENTER,
  FILL_AC_PW_TAB,
  FILL_TOTP,
};

struct Account { String lb, sc, un, pw; };

// S1: PIN 改存 Hash+Salt
struct SystemConfig {
  bool    isInitialized;
  char    masterPin[65];   // SHA-256 hex
  char    pinSalt[17];     // 16字元隨機 salt
  char    recoveryHash[65];
  uint8_t brightness;
  uint8_t vibration;
  int16_t timezoneOffsetMinutes; // UTC offset for display only; TOTP always uses UTC epoch
};

// ============================================================
// 物件
// ============================================================
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE);
RTC_DS3231        rtc;
USBHIDKeyboard    Keyboard;
Adafruit_NeoPixel pixel(1, PIN_RGB_LED, NEO_GRB + NEO_KHZ800);
WebServer         server(80);
DNSServer         dnsServer;

// ============================================================
// 全域狀態
// ============================================================
SystemMode currentMode    = MODE_BROWSE;
SystemMode prevMode       = MODE_BROWSE; // B5: 記錄連線前的模式
FillMode   activeFill     = FILL_PW_ONLY;

std::vector<Account> accounts;
int currentAccIdx = 0;

uint8_t      deviceMasterKey[32];
char         wifiPassword[9] = {0};
SystemConfig cfg;

// PIN 輸入
char          pinBuf[PIN_LEN + 1]    = {0};
int           pinBufIdx              = 0;
char          pinNewBuf[PIN_LEN + 1] = {0};
unsigned long pinInputStart          = 0;
unsigned long pinLastCharTime        = 0;

// S4: 失敗計數（持久化至 NVS）
int           pinFailCount   = 0;
unsigned long pinLockUntil   = 0;
bool          pinLocked      = false;   // PIN 20次永久鎖定
uint32_t      pinLockEndEpoch = 0;      // RTC epoch，reset 後仍維持鎖定
int           rcFailCount    = 0;
unsigned long rcLockUntil    = 0;
bool          rcWipePending  = false;   // RC 50次待確認清除
uint32_t      rcLockEndEpoch = 0;       // RTC epoch，reset 後仍維持鎖定

// Web 端失敗計數（不寫 NVS，重開機歸零）
static int           webPinFailCount  = 0;
static unsigned long webPinLockUntil  = 0;

// S6: 改PIN session
static char          pinChangeSession[17]  = {0};
static unsigned long pinChangeSessExpiry   = 0;

// 填入選單
int fillMenuSel = 0;
const int FILL_MENU_COUNT = 4;

// 設定選單
int     sysMenuSel      = 0;
bool    sysMenuEditing  = false;
uint8_t sysEditBackupVal = 0;
const int SYS_MENU_COUNT = 5;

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

// Config 模式
unsigned long lastOledUpdate   = 0;
unsigned long webConnectedTime = 0;

// S5: 衍生子金鑰
uint8_t aesKey[32];
uint8_t hmacKey[32];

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

// S4: 遞增鎖定時間（溢出安全）
unsigned long getLockMs(int failCount) {
  if (failCount < 5)   return 0;
  if (failCount <= 10) return 1UL  * 60UL * 1000UL;
  if (failCount <= 15) return 10UL * 60UL * 1000UL;
  if (failCount <= 20) return 60UL * 60UL * 1000UL;
  return                      24UL * 60UL * 60UL * 1000UL;
}

// S4: 判斷是否跨越寫入閾值
bool crossedPinThreshold(int count) {
  for (int t : PIN_SAVE_THRESHOLDS) if (count == t) return true;
  return false;
}
bool crossedRcThreshold(int count) {
  for (int t : RC_SAVE_THRESHOLDS) if (count == t) return true;
  return false;
}

bool isLockActive(unsigned long lockUntil, unsigned long now) {
  return lockUntil != 0 && (int32_t)(lockUntil - now) > 0;
}

uint32_t rtcEpochNow() {
  // The RTC stores a UTC Unix timestamp. Do not apply the display timezone here:
  // RFC 6238 TOTP is calculated from UTC Unix time.
  return rtc.now().unixtime();
}

DateTime localDisplayTime() {
  int64_t localEpoch = (int64_t)rtcEpochNow() +
                       (int64_t)cfg.timezoneOffsetMinutes * 60;
  return DateTime((uint32_t)localEpoch);
}

// ============================================================
// 1. 加密工具
// ============================================================
String base64Encode(const uint8_t* data, size_t len) {
  size_t outLen = 0;
  mbedtls_base64_encode(nullptr, 0, &outLen, data, len);
  uint8_t* buf = (uint8_t*)malloc(outLen + 1);
  if (!buf) return "";
  mbedtls_base64_encode(buf, outLen + 1, &outLen, data, len);
  buf[outLen] = '\0';
  String r = String((char*)buf); free(buf); return r;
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

// S5: HMAC 計算
void computeHMAC(const uint8_t* data, size_t len, uint8_t* out) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, hmacKey, 32);
  mbedtls_md_hmac_update(&ctx, data, len);
  mbedtls_md_hmac_finish(&ctx, out);
  mbedtls_md_free(&ctx);
}

// Authenticated encryption: version + IV(16) + ciphertext + HMAC(32).
String encryptCBC(const String& pt, const uint8_t* key, uint8_t version = 0x02) {
  if (version != 0x02 && version != 0x03) return "";
  if (pt.isEmpty()) return "";
  uint8_t iv[16]; esp_fill_random(iv, 16);
  int pLen = pt.length(), pad = 16 - (pLen % 16), cLen = pLen + pad;
  uint8_t* inB = (uint8_t*)malloc(cLen); if (!inB) return "";
  memcpy(inB, pt.c_str(), pLen); memset(inB + pLen, pad, pad);
  uint8_t* cipherB = (uint8_t*)malloc(cLen); if (!cipherB) { free(inB); return ""; }
  mbedtls_aes_context aes; mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, key, 256);
  uint8_t ivCopy[16]; memcpy(ivCopy, iv, 16);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, cLen, ivCopy, inB, cipherB);
  mbedtls_aes_free(&aes); free(inB);

  // combined = version + IV(16) + ciphertext
  int preHmacLen = 1 + 16 + cLen;
  uint8_t* preHmac = (uint8_t*)malloc(preHmacLen);
  if (!preHmac) { free(cipherB); return ""; }
  preHmac[0] = version;
  memcpy(preHmac + 1, iv, 16);
  memcpy(preHmac + 17, cipherB, cLen);
  free(cipherB);

  // HMAC
  uint8_t hmac[32]; computeHMAC(preHmac, preHmacLen, hmac);

  // final = preHmac + HMAC(32)
  uint8_t* final_buf = (uint8_t*)malloc(preHmacLen + 32);
  if (!final_buf) { free(preHmac); return ""; }
  memcpy(final_buf, preHmac, preHmacLen);
  memcpy(final_buf + preHmacLen, hmac, 32);
  free(preHmac);

  String r = base64Encode(final_buf, preHmacLen + 32);
  free(final_buf); return r;
}

// S5: v1 向下相容解密（舊格式 IV+密文）
String decryptV1(const String& cb64, const uint8_t* key) {
  uint8_t* combined = nullptr; size_t combinedLen = 0;
  if (!base64Decode(cb64, &combined, &combinedLen)) return "";
  if (combinedLen < 32) { free(combined); return ""; }
  uint8_t iv[16]; memcpy(iv, combined, 16);
  int cLen = combinedLen - 16;
  if (cLen % 16 != 0) { free(combined); return ""; }
  uint8_t* plainB = (uint8_t*)malloc(cLen + 1); if (!plainB) { free(combined); return ""; }
  mbedtls_aes_context aes; mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, key, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cLen, iv, combined + 16, plainB);
  mbedtls_aes_free(&aes); free(combined);
  int pad = plainB[cLen - 1];
  if (pad < 1 || pad > 16) { free(plainB); return ""; }
  for (int i = cLen - pad; i < cLen; i++) {
    if (plainB[i] != (uint8_t)pad) { free(plainB); return ""; }
  }
  plainB[cLen - pad] = '\0';
  String r = String((char*)plainB); free(plainB); return r;
}

// Authenticated decryption for a specific storage version.
String decryptAuthenticated(const String& cb64, const uint8_t* key, uint8_t expectedVersion) {
  uint8_t* buf = nullptr; size_t bufLen = 0;
  if (!base64Decode(cb64, &buf, &bufLen)) return "";
  // version(1) + IV(16) + one ciphertext block(16) + HMAC(32)
  if (bufLen < 65 || buf[0] != expectedVersion) { free(buf); return ""; }

  int preHmacLen = bufLen - 32;
  uint8_t* storedHmac = buf + preHmacLen;
  uint8_t calcHmac[32]; computeHMAC(buf, preHmacLen, calcHmac);
  if (memcmp(calcHmac, storedHmac, 32) != 0) { free(buf); return ""; }

  uint8_t iv[16]; memcpy(iv, buf + 1, 16);
  int cLen = preHmacLen - 17;
  if (cLen % 16 != 0) { free(buf); return ""; }
  uint8_t* plainB = (uint8_t*)malloc(cLen + 1); if (!plainB) { free(buf); return ""; }
  mbedtls_aes_context aes; mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, key, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cLen, iv, buf + 17, plainB);
  mbedtls_aes_free(&aes); free(buf);

  int pad = plainB[cLen - 1];
  if (pad < 1 || pad > 16) { free(plainB); return ""; }
  for (int i = cLen - pad; i < cLen; i++) {
    if (plainB[i] != (uint8_t)pad) { free(plainB); return ""; }
  }
  plainB[cLen - pad] = '\0';
  String result = String((char*)plainB); free(plainB); return result;
}

String decryptV2(const String& cb64, const uint8_t* key) {
  return decryptAuthenticated(cb64, key, 0x02);
}

String decryptV3(const String& cb64, const uint8_t* key) {
  return decryptAuthenticated(cb64, key, 0x03);
}


// v3 binds the HKDF-derived AES key to a distinct authenticated format marker.
String encrypt(const String& p) { return encryptCBC(p, aesKey, 0x03); }

// v0 used AES-ECB with this fixed key. It is only retained to recover existing
// alpha vaults; successful reads are immediately rewritten as v3 data.
static const uint8_t LEGACY_V0_KEY[33] = "SKeyUltimateSecureKey256Bit_v107";

String decryptV0(const String& cb64) {
  uint8_t* cipher = nullptr; size_t cipherLen = 0;
  if (!base64Decode(cb64, &cipher, &cipherLen)) return "";
  if (cipherLen < 16 || cipherLen % 16 != 0) { free(cipher); return ""; }
  uint8_t* plain = (uint8_t*)malloc(cipherLen + 1);
  if (!plain) { free(cipher); return ""; }
  mbedtls_aes_context aes; mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, LEGACY_V0_KEY, 256);
  for (size_t offset = 0; offset < cipherLen; offset += 16)
    mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, cipher + offset, plain + offset);
  mbedtls_aes_free(&aes); free(cipher);
  int pad = plain[cipherLen - 1];
  if (pad < 1 || pad > 16) { free(plain); return ""; }
  for (int i = (int)cipherLen - pad; i < (int)cipherLen; i++) {
    if (plain[i] != (uint8_t)pad) { free(plain); return ""; }
  }
  plain[cipherLen - pad] = '\0';
  String result = String((char*)plain); free(plain); return result;
}

// v2 is always the old deviceMasterKey format. v3 is always aesKey.
// The authenticated marker removes key selection based solely on CBC padding.
bool decryptVaultField(const String& c, String& plain, bool* needsMigration = nullptr) {
  if (needsMigration) *needsMigration = false;
  if (c.isEmpty()) { plain = ""; return true; }

  uint8_t* raw = nullptr; size_t rawLen = 0;
  uint8_t version = 0;
  if (base64Decode(c, &raw, &rawLen) && rawLen > 0) version = raw[0];
  if (raw) free(raw);

  if (version == 0x03) {
    plain = decryptV3(c, aesKey);
    if (!plain.isEmpty()) return true;
  } else if (version == 0x02) {
    plain = decryptV2(c, deviceMasterKey);
    if (!plain.isEmpty()) {
      if (needsMigration) *needsMigration = true;
      return true;
    }
  }

  // An unauthenticated v0/v1 ciphertext can start with 0x02 or 0x03 by chance.
  // Only a successful authenticated decrypt classifies the field as v2/v3.
  plain = decryptV1(c, deviceMasterKey);
  if (!plain.isEmpty()) {
    if (needsMigration) *needsMigration = true;
    return true;
  }

  plain = decryptV0(c);
  if (!plain.isEmpty()) {
    if (needsMigration) *needsMigration = true;
    return true;
  }
  return false;
}

String decrypt(const String& c) {
  String plain;
  return decryptVaultField(c, plain) ? plain : "";
}

String sha256Hex(const String& s) {
  uint8_t hash[32];
  mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const uint8_t*)s.c_str(), s.length());
  mbedtls_sha256_finish(&ctx, hash); mbedtls_sha256_free(&ctx);
  char hex[65];
  for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", hash[i]);
  hex[64] = '\0'; return String(hex);
}

// ============================================================
// 2. Base32 (TOTP)
// ============================================================
int b32Decode(String s, uint8_t* out, int maxLen) {
  const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  uint32_t value = 0; int bits = 0, count = 0;
  for (int i = 0; i < (int)s.length() && count < maxLen; i++) {
    char c = s[i];
    if (c == '=') break;
    const char* found = strchr(alphabet, c);
    if (!found) return 0;
    value = (value << 5) | (found - alphabet); bits += 5;
    if (bits >= 8) { out[count++] = (value >> (bits - 8)) & 0xFF; bits -= 8; }
  }
  return count;
}

bool isValidTotpSecret(String s) {
  s.trim();
  if (s.isEmpty()) return true;
  s.toUpperCase();
  bool paddingStarted = false;
  for (int i = 0; i < (int)s.length(); i++) {
    char c = s[i];
    if (c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n') continue;
    if (c == '=') { paddingStarted = true; continue; }
    if (paddingStarted || !((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) return false;
  }
  return true;
}

String normalizeTotpSecret(String s) {
  s.trim(); s.toUpperCase();
  String out;
  for (int i = 0; i < (int)s.length(); i++) {
    char c = s[i];
    if (c != ' ' && c != '-' && c != '\t' && c != '\r' && c != '\n') out += c;
  }
  return out;
}

bool makeTotpCode(const String& secret, uint32_t utcEpoch, String& code) {
  String normalized = normalizeTotpSecret(secret);
  if (normalized.isEmpty() || !isValidTotpSecret(normalized)) return false;
  uint8_t secretBytes[80];
  int secretLen = b32Decode(normalized, secretBytes, sizeof(secretBytes));
  if (secretLen <= 0) return false;
  TOTP totp(secretBytes, secretLen);
  char* rawCode = totp.getCode(utcEpoch);
  if (!rawCode) return false;
  code = String(rawCode);
  if (code.length() != 6) return false;
  for (int i = 0; i < 6; i++) if (code[i] < '0' || code[i] > '9') return false;
  return true;
}

// ============================================================
// 3. S3: 設備密鑰移至 NVS，S5: HKDF 衍生子金鑰
// ============================================================
void hkdfSha256(const uint8_t* ikm, size_t ikmLen,
                const uint8_t* info, size_t infoLen,
                uint8_t* out, size_t outLen) {
  uint8_t zeroSalt[32] = {0};
  uint8_t prk[32];
  mbedtls_md_context_t ctx;
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, md, 1);
  mbedtls_md_hmac_starts(&ctx, zeroSalt, sizeof(zeroSalt));
  mbedtls_md_hmac_update(&ctx, ikm, ikmLen);
  mbedtls_md_hmac_finish(&ctx, prk);
  mbedtls_md_free(&ctx);

  uint8_t block[32];
  uint8_t counter = 1;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, md, 1);
  mbedtls_md_hmac_starts(&ctx, prk, sizeof(prk));
  mbedtls_md_hmac_update(&ctx, info, infoLen);
  mbedtls_md_hmac_update(&ctx, &counter, 1);
  mbedtls_md_hmac_finish(&ctx, block);
  mbedtls_md_free(&ctx);

  memcpy(out, block, min(outLen, sizeof(block)));
}

void deriveKeys() {
  hkdfSha256(deviceMasterKey, 32, (const uint8_t*)"AES", 3, aesKey, 32);
  hkdfSha256(deviceMasterKey, 32, (const uint8_t*)"HMAC", 4, hmacKey, 32);
}

void initDeviceKey() {
  Preferences prefs;
  prefs.begin("skey", false);
  size_t len = prefs.getBytes("devkey", deviceMasterKey, 32);
  if (len != 32 && LittleFS.exists("/device.key")) {
    // v1 stored its 32-byte master key in LittleFS. Preserve that key before
    // removing the file, otherwise its vault becomes permanently unreadable.
    File legacyKey = LittleFS.open("/device.key", "r");
    if (legacyKey && legacyKey.size() == 32 && legacyKey.read(deviceMasterKey, 32) == 32) {
      prefs.putBytes("devkey", deviceMasterKey, 32);
      len = 32;
    }
    if (legacyKey) legacyKey.close();
  }
  if (len != 32) {
    esp_fill_random(deviceMasterKey, 32);
    prefs.putBytes("devkey", deviceMasterKey, 32);
  }
  prefs.end();
  if (LittleFS.exists("/device.key")) LittleFS.remove("/device.key");
  deriveKeys();
}

// ============================================================
// 4. S1: PIN Hash, S4: NVS 失敗計數
// ============================================================

// S1: 設定新 PIN（生成 salt + 存 hash）
void setNewPin(const char* newPin) {
  const char* chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (int i = 0; i < 16; i++)
    cfg.pinSalt[i] = chars[esp_random() % 36];
  cfg.pinSalt[16] = '\0';
  String salted = String(cfg.pinSalt) + String(newPin);
  strncpy(cfg.masterPin, sha256Hex(salted).c_str(), 64);
  cfg.masterPin[64] = '\0';
}

// S1: 驗證 PIN
bool verifyPin() {
  String salted = String(cfg.pinSalt) + String(pinBuf);
  return (sha256Hex(salted) == String(cfg.masterPin));
}

bool verifyPinString(String pin) {
  pin.toUpperCase();
  if (pin.length() != PIN_LEN) return false;
  String salted = String(cfg.pinSalt) + pin;
  return (sha256Hex(salted) == String(cfg.masterPin));
}

// S4: NVS 失敗計數讀寫
void saveFailCounts() {
  Preferences prefs;
  prefs.begin("skey", false);
  prefs.putInt("pinFail",    pinFailCount);
  prefs.putBool("pinLocked", pinLocked);
  prefs.putUInt("pinLockEnd", pinLockEndEpoch);
  prefs.putInt("rcFail",     rcFailCount);
  prefs.putUInt("rcLockEnd", rcLockEndEpoch);
  prefs.putBool("rcWipe",    rcWipePending);
  prefs.end();
}

void loadFailCounts() {
  Preferences prefs;
  prefs.begin("skey", true);
  pinFailCount   = prefs.getInt("pinFail",    0);
  pinLocked      = prefs.getBool("pinLocked", false);
  pinLockEndEpoch = prefs.getUInt("pinLockEnd", 0);
  rcFailCount    = prefs.getInt("rcFail",     0);
  rcLockEndEpoch = prefs.getUInt("rcLockEnd", 0);
  rcWipePending  = prefs.getBool("rcWipe",    false);
  prefs.end();

  uint32_t now = rtcEpochNow();
  if (pinLockEndEpoch > now) {
    pinLockUntil = millis() + (unsigned long)(pinLockEndEpoch - now) * 1000UL;
  } else {
    pinLockEndEpoch = 0;
    pinLockUntil = 0;
  }

  if (rcLockEndEpoch > now) {
    rcLockUntil = millis() + (unsigned long)(rcLockEndEpoch - now) * 1000UL;
  } else {
    rcLockEndEpoch = 0;
    rcLockUntil = 0;
  }
}

void setPinLock(unsigned long lockMs) {
  if (lockMs == 0) return;
  pinLockUntil = millis() + lockMs;
  pinLockEndEpoch = rtcEpochNow() + (uint32_t)((lockMs + 999UL) / 1000UL);
}

void setRcLock(unsigned long lockMs) {
  if (lockMs == 0) return;
  rcLockUntil = millis() + lockMs;
  rcLockEndEpoch = rtcEpochNow() + (uint32_t)((lockMs + 999UL) / 1000UL);
}

void notePinSuccess() {
  pinFailCount = 0;
  pinLocked = false;
  pinLockUntil = 0;
  pinLockEndEpoch = 0;
  saveFailCounts();
}

void notePinFailure() {
  pinFailCount++;
  unsigned long lockMs = getLockMs(pinFailCount);
  if (lockMs > 0) setPinLock(lockMs);
  if (pinFailCount >= MAX_PIN_FAIL_PERM) pinLocked = true;
  if (lockMs > 0 || crossedPinThreshold(pinFailCount) || pinLocked) saveFailCounts();
}

void noteRcSuccess() {
  rcFailCount = 0;
  rcLockUntil = 0;
  rcLockEndEpoch = 0;
  rcWipePending = false;
  pinLocked = false;
  pinFailCount = 0;
  pinLockUntil = 0;
  pinLockEndEpoch = 0;
  saveFailCounts();
}

void noteRcFailure() {
  rcFailCount++;
  unsigned long lockMs = getLockMs(rcFailCount);
  if (lockMs > 0) setRcLock(lockMs);
  if (rcFailCount >= MAX_RC_FAIL_WIPE) rcWipePending = true;
  if (lockMs > 0 || crossedRcThreshold(rcFailCount) || rcWipePending) saveFailCounts();
}

// ============================================================
// 5. 設定讀寫
// ============================================================
void saveConfig() {
  File f = LittleFS.open("/config.json", "w"); if (!f) return;
  JsonDocument doc;
  doc["init"]   = cfg.isInitialized;
  doc["pin"]    = String(cfg.masterPin);   // 已是 hash
  doc["salt"]   = String(cfg.pinSalt);
  doc["rHash"]  = String(cfg.recoveryHash);
  doc["bright"] = cfg.brightness;
  doc["vib"]    = cfg.vibration;
  doc["tzMin"]  = cfg.timezoneOffsetMinutes;
  serializeJson(doc, f); f.close();
}

void loadConfig() {
  cfg.isInitialized = false;
  memset(cfg.masterPin,    0, sizeof(cfg.masterPin));
  memset(cfg.pinSalt,      0, sizeof(cfg.pinSalt));
  memset(cfg.recoveryHash, 0, sizeof(cfg.recoveryHash));
  cfg.brightness = 2; cfg.vibration = 2; cfg.timezoneOffsetMinutes = 0;
  if (!LittleFS.exists("/config.json")) return;
  File f = LittleFS.open("/config.json", "r"); if (!f) return;
  JsonDocument doc;
  if (deserializeJson(doc, f) != DeserializationError::Ok) { f.close(); return; }
  cfg.isInitialized = doc["init"] | false;
  String pin  = doc["pin"]   | "";
  String salt = doc["salt"]  | "";
  String rh   = doc["rHash"] | "";
  strncpy(cfg.masterPin,    pin.c_str(),  64); cfg.masterPin[64]    = '\0';
  strncpy(cfg.pinSalt,      salt.c_str(), 16); cfg.pinSalt[16]      = '\0';
  strncpy(cfg.recoveryHash, rh.c_str(),   64); cfg.recoveryHash[64] = '\0';
  cfg.brightness = doc["bright"] | 2;
  cfg.vibration  = doc["vib"]    | 2;
  cfg.timezoneOffsetMinutes = doc["tzMin"] | 0;
  if (cfg.timezoneOffsetMinutes < -720 || cfg.timezoneOffsetMinutes > 840)
    cfg.timezoneOffsetMinutes = 0;
  f.close();
  if (cfg.isInitialized && pin.length() == PIN_LEN && salt.isEmpty()) {
    setNewPin(pin.c_str());
    saveConfig();
  }
}

void applyBrightness() { u8g2.setContrast(BRIGHT_TABLE[cfg.brightness]); }

void generateWifiPassword() {
  const char* chars = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
  int len = strlen(chars);
  for (int i = 0; i < 8; i++) wifiPassword[i] = chars[esp_random() % len];
  wifiPassword[8] = '\0';
}

String generateRecoveryCode() {
  const char* chars = "123ABC";
  String code = "";
  for (int i = 0; i < RECOVERY_LEN; i++) code += chars[esp_random() % 6];
  return code;
}

// ============================================================
// 6. 帳號讀寫（含 S5: v1→v2 自動升級）
// ============================================================
void saveAccounts();

void loadAccounts() {
  accounts.clear();
  if (!LittleFS.exists("/vault.json")) return;
  File f = LittleFS.open("/vault.json", "r"); if (!f) return;
  JsonDocument doc;
  if (deserializeJson(doc, f) != DeserializationError::Ok) { f.close(); return; }
  for (JsonObject o : doc.as<JsonArray>()) {
    if ((int)accounts.size() >= MAX_ACCOUNTS) break;
    accounts.push_back({o["lb"], o["sc"], o["un"], o["pw"]});
  }
  f.close();

  // Migrate v1 CBC, v2 deviceMasterKey data, and alpha v0 ECB into v3/aesKey.
  bool needUpgrade = false;
  auto tryUpgrade = [&](String& field) {
    if (field.isEmpty()) return;
    String plain;
    bool fieldNeedsMigration = false;
    if (decryptVaultField(field, plain, &fieldNeedsMigration) && fieldNeedsMigration) {
      String upgraded = encrypt(plain);
      if (!upgraded.isEmpty()) { field = upgraded; needUpgrade = true; }
    }
  };
  for (auto& a : accounts) {
    tryUpgrade(a.lb); tryUpgrade(a.sc);
    tryUpgrade(a.un); tryUpgrade(a.pw);
  }
  if (needUpgrade) saveAccounts();
}

void saveAccounts() {
  File f = LittleFS.open("/vault.json", "w"); if (!f) return;
  JsonDocument doc; JsonArray arr = doc.to<JsonArray>();
  for (auto& a : accounts) {
    JsonObject o = arr.add<JsonObject>();
    o["lb"]=a.lb; o["sc"]=a.sc; o["un"]=a.un; o["pw"]=a.pw;
  }
  serializeJson(doc, f); f.close();
}

// ============================================================
// 6. 反饋
// ============================================================
void feedback(int ms, uint32_t color) {
  int vms = MOTOR_TABLE[cfg.vibration];
  digitalWrite(PIN_MOTOR, HIGH);
  if (color) { pixel.setPixelColor(0, color); pixel.show(); }
  delay(min(ms, (int)vms));
  digitalWrite(PIN_MOTOR, LOW);
  if (ms > vms && color) delay(ms - vms);
  pixel.setPixelColor(0, 0); pixel.show();
}

// ============================================================
// 7. HID
// ============================================================
void sendStringReliable(const String& s, uint8_t charDelay = KBD_CHAR_DELAY_MS) {
  delay(20);
  for (unsigned int i = 0; i < (unsigned int)s.length(); i++) {
    Keyboard.write((uint8_t)s[i]); delay(charDelay);
  }
}

// ============================================================
// 8. 按鍵讀取 (B1修正組合鍵)
// ============================================================
ButtonEvt getButton() {
  bool k1 = (digitalRead(PIN_K1) == LOW);
  bool k2 = (digitalRead(PIN_K2) == LOW);
  bool k3 = (digitalRead(PIN_K3) == LOW);
  bool k4 = (digitalRead(PIN_K4) == LOW);
  if (!k1 && !k2 && !k3 && !k4) return {KEY_VAL_NONE};

  delay(COMBO_DETECT_MS);
  k1 = (digitalRead(PIN_K1) == LOW);
  k2 = (digitalRead(PIN_K2) == LOW);
  k3 = (digitalRead(PIN_K3) == LOW);
  k4 = (digitalRead(PIN_K4) == LOW);

  if (k1 && k2) {
    while (digitalRead(PIN_K1) == LOW || digitalRead(PIN_K2) == LOW) delay(10);
    delay(20); feedback(60, 0x00FFFF);
    return {KEY_VAL_COMBO};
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
  memset(pinBuf, 0, sizeof(pinBuf));
  pinBufIdx       = 0;
  pinInputStart   = millis();
  pinLastCharTime = 0;
}

inline void pinBufAddChar(char c) {
  if (pinBufIdx < PIN_LEN) {
    pinBuf[pinBufIdx++] = c;
    pinBuf[pinBufIdx]   = '\0';
    pinLastCharTime     = millis();
  }
}

inline void pinBufDelChar() {
  if (pinBufIdx > 0) {
    pinBuf[--pinBufIdx] = '\0';
    pinLastCharTime     = 0;
  }
}

bool isPinChar(uint8_t v) {
  return (v=='1'||v=='2'||v=='3'||v=='A'||v=='B'||v=='C');
}
// verifyPin() 已在 S1 區段定義

// ============================================================
// 10. 繪圖工具
// ============================================================
void drawClockBar() {
  DateTime now = localDisplayTime();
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

// 右側頁面指示器（通用）
// currentPage: 目前頁, totalPages: 總頁數, x: X座標起點
void drawPageIndicator(int currentPage, int totalPages, int x = 122) {
  int maxShow = min(totalPages, INDICATOR_MAX);
  for (int i = 0; i < maxShow; i++) {
    int y = INDICATOR_Y0 + i * INDICATOR_DY;
    if (i == currentPage) u8g2.drawBox(x, y, 3, 3);
    else                  u8g2.drawPixel(x + 1, y + 1);
  }
}

void drawPinInput(const char* title, bool showChars = false) {
  u8g2.setFont(u8g2_font_helvB10_tr);
  int tw = u8g2.getStrWidth(title);
  u8g2.drawStr((128 - tw) / 2, 20, title);

  unsigned long elapsed = millis() - pinInputStart;
  if (elapsed < PIN_TIMEOUT_MS) {
    int rem = (PIN_TIMEOUT_MS - elapsed) / 1000;
    char tbuf[6]; sprintf(tbuf, "%2ds", rem);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(100, 20, tbuf);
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

  if (pinFailCount > 0) {
    char fbuf[20]; sprintf(fbuf, "Fail:%d/%d", pinFailCount, MAX_PIN_FAIL_PERM);
    u8g2.setFont(u8g2_font_5x7_tf);
    u8g2.drawStr(36, 62, fbuf);
  }
}

// B1修復：等級條在反白區域外繪製
void drawLevelBar(int x, int y, int level) {
  for (int i = 0; i < BRIGHT_LEVELS; i++) {
    if (i <= level) u8g2.drawBox(x + i * 10, y, 8, 8);
    else            u8g2.drawFrame(x + i * 10, y, 8, 8);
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
    u8g2.drawStr(10, 54, "Hold K4: Config Mode");
    return;
  }
  Account& a = accounts[currentAccIdx];
  String name   = decrypt(a.lb);
  String secret = decrypt(a.sc);
  uint32_t totpEpoch = rtcEpochNow();

  u8g2.setFont(u8g2_font_helvB10_tr);
  int w = u8g2.getStrWidth(name.c_str());
  if (w > 108) { u8g2.setFont(u8g2_font_6x10_tf); w = u8g2.getStrWidth(name.c_str()); }
  u8g2.setCursor((118 - w) / 2, 26); u8g2.print(name);

  String code;
  if (makeTotpCode(secret, totpEpoch, code)) {
    u8g2.setFont(u8g2_font_logisoso20_tn);
    int cw = u8g2.getStrWidth(code.c_str());
    u8g2.setCursor((118 - cw) / 2, 50); u8g2.print(code);
    u8g2.drawFrame(6, 54, 108, 5);
    int fill = map(totpEpoch % 30, 0, 30, 0, 106);
    if (fill > 0) u8g2.drawBox(7, 55, fill, 3);
  } else {
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.drawStr(21, 46, secret.isEmpty() ? "No TOTP Key" : "Invalid TOTP Key");
  }

  // 右側指示器
  drawPageIndicator(currentAccIdx, (int)accounts.size());
}

// ============================================================
// 12. 填入選單
// ============================================================
void drawFillMenu() {
  const char* items[FILL_MENU_COUNT] = {
    "1. Password",
    "2. Acct+PW (Ent)",
    "3. Acct+PW (Tab)",
    "4. TOTP Code"
  };
  u8g2.setFont(u8g2_font_helvB10_tr);
  u8g2.drawStr(20, 11, "SELECT MODE");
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

// ============================================================
// 13. 填入完成提示 (B3修復：統一在底部繪製)
// ============================================================
void drawFillDone() {
  u8g2.setFont(u8g2_font_helvB10_tr);
  int lw = u8g2.getStrWidth(fillDoneLabel.c_str());
  if (lw > 120) { u8g2.setFont(u8g2_font_6x10_tf); lw = u8g2.getStrWidth(fillDoneLabel.c_str()); }
  u8g2.drawStr((128 - lw) / 2, 16, fillDoneLabel.c_str());
  // 圓圈打勾
  u8g2.drawCircle(64, 38, 12);
  u8g2.drawLine(57, 38, 62, 44);
  u8g2.drawLine(62, 44, 72, 30);
  u8g2.setFont(u8g2_font_6x10_tf);
  int mw = u8g2.getStrWidth(fillDoneMode.c_str());
  u8g2.drawStr((128 - mw) / 2, 60, fillDoneMode.c_str());
}

// ============================================================
// 14. 設定選單 (F3: 捲動式，前後各一項，< N > 數字顯示)
// ============================================================
void drawSysMenu() {
  const char* labels[SYS_MENU_COUNT] = {
    "Brightness",
    "Vibration",
    "Recovery Code",
    "Reset PIN",
    "Factory Reset"
  };

  // 標題列
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(2, 10, "SYSTEM MENU");
  // 右上角顯示當前項/總數
  char idxBuf[8]; sprintf(idxBuf, "[%d/%d]", sysMenuSel+1, SYS_MENU_COUNT);
  int iw = u8g2.getStrWidth(idxBuf);
  u8g2.drawStr(114 - iw, 10, idxBuf);
  u8g2.drawHLine(0, 12, 128);

  // 三列：上一項 / 當前項（中央反白）/ 下一項
  // Y座標：上=26, 中=40, 下=54
  struct { int sel; int y; bool isCurrent; } rows[3] = {
    { sysMenuSel - 1, 26, false },
    { sysMenuSel,     40, true  },
    { sysMenuSel + 1, 54, false },
  };

  for (auto& row : rows) {
    if (row.sel < 0 || row.sel >= SYS_MENU_COUNT) continue;

    if (row.isCurrent) {
      // 當前項反白（只佔中央區域，不碰右側指示器）
      u8g2.drawBox(0, row.y - 10, 118, 13);
      u8g2.setDrawColor(0);
    } else {
      u8g2.setFont(u8g2_font_5x7_tf);
    }

    if (row.isCurrent) {
      u8g2.setFont(u8g2_font_6x10_tf);
    }

    if (row.sel == 0 || row.sel == 1) {
      // Brightness / Vibration：標籤 + < N > 顯示
      uint8_t val = (row.sel == 0) ? cfg.brightness : cfg.vibration;
      char lvlBuf[8]; sprintf(lvlBuf, "< %d >", val + 1);  // 顯示1-5
      u8g2.drawStr(3, row.y, labels[row.sel]);
      int lw = u8g2.getStrWidth(lvlBuf);
      u8g2.drawStr(115 - lw, row.y, lvlBuf);
    } else {
      u8g2.drawStr(3, row.y, labels[row.sel]);
    }

    if (row.isCurrent) u8g2.setDrawColor(1);
  }

  // 底部固定提示（不被任何內容遮蓋）
  u8g2.drawHLine(0, 56, 118);
  u8g2.setFont(u8g2_font_5x7_tf);
  if (sysMenuEditing) {
    u8g2.drawStr(2, 63, "K1:+ K2:- K3:Save K4-hold:Cancel");
  } else {
    u8g2.drawStr(2, 63, "K3:OK  K4-hold:Back");
  }

  // 右側頁面指示點（不受反白影響）
  drawPageIndicator(sysMenuSel, SYS_MENU_COUNT);
}

// ============================================================
// 15. Config QR
// ============================================================
void drawConfig() {
  u8g2.setDrawColor(1); u8g2.drawBox(30, 0, 68, 64);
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
  u8g2.setFont(u8g2_font_4x6_tf);
  u8g2.drawStr(1,  9, "WiFi:");
  u8g2.drawStr(1, 18, "SKey-");
  u8g2.drawStr(1, 27, "Admin");
  u8g2.drawStr(1, 39, "PW:");
  char pw1[5], pw2[5];
  strncpy(pw1, wifiPassword, 4); pw1[4] = '\0';
  strncpy(pw2, wifiPassword+4, 4); pw2[4] = '\0';
  u8g2.drawStr(1, 50, pw1); u8g2.drawStr(1, 60, pw2);
}

// B5: 網頁連線提示畫面
void drawWebConnected() {
  u8g2.setFont(u8g2_font_helvB10_tr);
  u8g2.drawStr(14, 28, "Web Connected");
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(20, 44, "Management active");
}

// ============================================================
// 16. 首次開機畫面
// ============================================================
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

// ============================================================
// 17. Recovery Code 輸入畫面 (B3修復：移除return，統一繪製)
// ============================================================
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
    char fbuf[24]; sprintf(fbuf, "Fail:%d/%d", rcFailCount, MAX_RC_FAIL_WIPE);
    u8g2.drawStr(2, 63, fbuf);
  } else {
    u8g2.drawStr(2, 63, "1/2/3/A/B/C  DEL K4");
  }
}

// ============================================================
// 18. 網頁伺服器
// ============================================================
static char webSessionToken[17] = {0};
static bool webSessionValid      = false;
static unsigned long webSessionExpiry = 0;
#define WEB_SESSION_MS (30UL * 60UL * 1000UL)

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

String getCsrfToken() {
  return sha256Hex(String(webSessionToken) + "csrf").substring(0, 16);
}

bool checkCsrf() {
  return checkSession() && server.arg("_csrf") == getCsrfToken();
}

String escHtml(String s) {
  s.replace("&",  "&amp;");
  s.replace("<",  "&lt;");
  s.replace(">",  "&gt;");
  s.replace("\"", "&quot;");
  s.replace("'",  "&#39;");
  return s;
}

String htmlHead(const char* title) {
  return String("<!DOCTYPE html><html><head>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<meta charset='utf-8'><title>") + title + "</title>"
    "<style>"
    ":root{--bg:#0f0f13;--card:#1a1a22;--border:#2a2a36;--accent:#00e5ff;"
    "--danger:#ff4444;--ok:#00cc66;--text:#e0e0e0;--sub:#888;}"
    "body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);"
    "padding:16px;max-width:500px;margin:auto;}"
    "h2{color:var(--accent);margin:0 0 4px;}"
    "hr{border:none;border-top:1px solid var(--border);margin:14px 0;}"
    ".card{background:var(--card);border:1px solid var(--border);border-radius:10px;"
    "padding:14px;margin-bottom:12px;cursor:default;}"
    "input{width:100%;padding:10px;margin:6px 0;background:#222230;"
    "border:1px solid var(--border);border-radius:6px;color:var(--text);"
    "box-sizing:border-box;font-size:15px;}"
    "button{padding:10px 16px;border:none;border-radius:6px;cursor:pointer;"
    "font-size:14px;font-weight:600;margin:4px 2px;}"
    ".btn-ok{background:var(--ok);color:#000;}"
    ".btn-danger{background:var(--danger);color:#fff;}"
    ".btn-blue{background:#1e90ff;color:#fff;}"
    ".btn-full{width:100%;margin:8px 0;}"
    ".sub{color:var(--sub);font-size:12px;}"
    ".pin-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;"
    "max-width:260px;margin:12px auto;}"
    ".pin-btn{height:56px;font-size:22px;font-weight:700;"
    "background:var(--card);color:var(--accent);"
    "border:2px solid var(--accent);border-radius:10px;cursor:pointer;}"
    ".pin-display{font-size:28px;letter-spacing:10px;text-align:center;"
    "padding:10px;color:var(--accent);min-height:48px;}"
    // N2: 拖曳樣式
    ".drag-handle{cursor:grab;color:var(--sub);margin-right:8px;font-size:18px;"
    "user-select:none;-webkit-user-select:none;}"
    ".card.dragging{opacity:0.5;border:2px dashed var(--accent);}"
    ".card.drag-over{border:2px solid var(--accent);}"
    ".msg-error{color:var(--danger);font-size:13px;margin:4px 0;min-height:18px;}"
    "</style></head><body>";
}

// 共用 PIN widget
String pinInputWidget(const String& inputId, const String& displayId,
                      const String& submitFn = "") {
  String h = "<div class='pin-display' id='" + displayId + "'>_ _ _ _</div>";
  h += "<div class='pin-grid'>";
  const char* btns[] = {"1","2","3","A","B","C"};
  for (int i = 0; i < 6; i++) {
    h += String("<button type='button' class='pin-btn' onclick=\"pinAdd_")
      + inputId + "('" + btns[i] + "')\">" + btns[i] + "</button>";
  }
  h += "</div><div style='text-align:center'>";
  h += "<button type='button' class='btn-blue' style='width:80px;' "
       "onclick=\"pinDel_" + inputId + "()\">DEL</button>";
  if (!submitFn.isEmpty()) {
    h += " <button type='button' class='btn-ok' style='width:80px;' "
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
  h += "</script>";
  return h;
}

void handleWebRoot() {
  if (checkSession()) {
    server.sendHeader("Location", "/manage", true);
    server.send(302, "text/plain", ""); return;
  }
  String h = htmlHead("SKey Login");
  h += "<h2>&#128273; SKey Pro</h2>"
       "<p class='sub'>Enter device PIN</p><hr><div class='card'>";
  h += pinInputWidget("lpin", "lpd", "submitLogin()");
  h += "</div><script>"
       "function submitLogin(){"
       "var p=document.getElementById('lpin').value;"
       "if(p.length!==4){alert('Enter 4 chars');return;}"
       "fetch('/auth',{method:'POST',"
       "headers:{'Content-Type':'application/x-www-form-urlencoded'},"
       "body:'pin='+p})"
       ".then(r=>r.json()).then(d=>{"
       "if(d.ok){location.href='/manage';}"
       "else{_p_lpin=[];_upd_lpin();"
       "alert('Wrong PIN ('+d.remain+' left)');}});}"
       "</script></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebAuth() {
  String pin = server.arg("pin"); pin.toUpperCase();
  unsigned long now = millis();
  if (isLockActive(webPinLockUntil, now)) {
    server.send(429, "application/json", "{\"ok\":false,\"locked\":true}");
    return;
  }

  if (verifyPinString(pin)) {
    webPinFailCount = 0;
    webPinLockUntil = 0;
    generateSessionToken();
    server.sendHeader("Set-Cookie",
      String("sk=") + webSessionToken + "; Path=/; HttpOnly; SameSite=Strict");
    server.send(200, "application/json", "{\"ok\":true}");
    // B5: 觸發連線提示
    webConnectedTime = millis();
    prevMode    = currentMode;
    currentMode = MODE_WEB_CONNECTED;
    feedback(100, 0x00FF00);
  } else {
    webPinFailCount++;
    unsigned long lockMs = getLockMs(webPinFailCount);
    if (lockMs > 0) webPinLockUntil = millis() + lockMs;
    int remain = max(0, MAX_PIN_FAIL_PERM - webPinFailCount);
    char buf[64]; sprintf(buf, "{\"ok\":false,\"remain\":%d}", remain);
    server.send(200, "application/json", buf);
  }
}

// N7: 管理頁加入自動校時JS
void handleWebManage() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }

  String h = htmlHead("SKey Manage");
  String csrf = getCsrfToken();
  h += "<h2>&#128273; SKey Pro</h2><hr>";
  // F1: 自動校時加入 timezone offset
  h += "<script>"
       "var CSRF='" + csrf + "';"
       "if(!sessionStorage.getItem('tsynced_v2')){"
       "  var now=new Date();"
       "  var utcTs=Math.floor(now.getTime()/1000);"
       "  var tzMin=-now.getTimezoneOffset();" // minutes east of UTC, display only
       "  fetch('/set_time',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},"
       "    body:'t='+utcTs+'&tz='+tzMin+'&_csrf='+CSRF})"
       "  .then(()=>sessionStorage.setItem('tsynced_v2','1'));}"
       "</script>";

  // F4: 帳號列表，改回上下按鈕
  h += "<div id='accList'>";
  for (int i = 0; i < (int)accounts.size(); i++) {
    String lb = escHtml(decrypt(accounts[i].lb));
    String un = escHtml(decrypt(accounts[i].un));
    h += "<div class='card' id='acc" + String(i) + "'>";
    h += "<b>" + lb + "</b> <span class='sub'>" + un + "</span>";
    h += "<div style='margin-top:8px;display:flex;gap:6px;flex-wrap:wrap;'>";
    h += "<a href='/edit?i=" + String(i) + "'><button class='btn-blue'>Edit</button></a>";
    // F4: 上下按鈕，fetch後reload
    if (i > 0) {
      h += "<button onclick=\"moveAcc(" + String(i) + ",'up')\" "
           "style='background:#555;color:#fff;'>&#8593;</button>";
    }
    if (i < (int)accounts.size() - 1) {
      h += "<button onclick=\"moveAcc(" + String(i) + ",'dn')\" "
           "style='background:#555;color:#fff;'>&#8595;</button>";
    }
    h += "<form action='/del' method='POST' style='display:inline;margin:0;'>"
         "<input type='hidden' name='_csrf' value='" + csrf + "'>"
         "<input type='hidden' name='i' value='" + String(i) + "'>"
         "<button type='submit' class='btn-danger' onclick=\"return confirm('Delete?')\">Del</button>"
         "</form>";
    h += "</div></div>";
  }
  h += "</div>";

  // F4: 上下移動JS，fetch完成後reload整頁
  h += "<script>"
       "function moveAcc(i,dir){"
       "  fetch('/'+(dir==='up'?'moveup':'movedown'),{method:'POST',"
       "    headers:{'Content-Type':'application/x-www-form-urlencoded'},"
       "    body:'i='+i+'&_csrf='+CSRF})"
       "  .then(function(r){if(r.ok)location.reload();});}"
       "</script>";

  if ((int)accounts.size() < MAX_ACCOUNTS) {
    h += "<hr><h3>Add Account</h3><div class='card'>"
         "<form action='/add' method='POST'>"
         "<input type='hidden' name='_csrf' value='" + csrf + "'>"
         "Label: <input name='l' required maxlength='32'>"
         "TOTP: <input name='s' maxlength='105'>"
         "Username: <input name='u' maxlength='64'>"
         "Password: <input name='p' type='password' maxlength='64'>"
         "<button type='submit' class='btn-ok btn-full'>&#10003; Save</button>"
         "</form></div>";
  }

  h += "<hr>"
       "<a href='/changepin'><button class='btn-blue'>Change PIN</button></a>"
       " <a href='/logout'><button style='background:#444;color:#fff;'>Logout</button></a>"
       "</body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebLogout() {
  webSessionValid = false;
  server.sendHeader("Location", "/", true); server.send(302,"","");
}

void handleWebSetTime() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  if (!server.hasArg("t") || !server.hasArg("tz")) { server.send(400, "", ""); return; }
  unsigned long utcTs = strtoul(server.arg("t").c_str(), nullptr, 10);
  long timezoneOffset = strtol(server.arg("tz").c_str(), nullptr, 10);
  if (utcTs <= 1600000000UL || utcTs >= 4102444800UL ||
      timezoneOffset < -720 || timezoneOffset > 840) {
    server.send(400, "", ""); return;
  }
  rtc.adjust(DateTime((uint32_t)utcTs));
  cfg.timezoneOffsetMinutes = (int16_t)timezoneOffset;
  saveConfig();
  server.send(200, "text/plain", "OK");
}

void handleWebDel() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  int idx = server.arg("i").toInt();
  if (idx >= 0 && idx < (int)accounts.size()) {
    accounts.erase(accounts.begin() + idx);
    if (currentAccIdx >= (int)accounts.size())
      currentAccIdx = max(0, (int)accounts.size()-1);
    saveAccounts();
  }
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

void handleWebReorder() {
  if (!checkCsrf()) { server.send(403,"",""); return; }
  String orderStr = server.arg("order");
  if (orderStr.isEmpty()) { server.send(400,"",""); return; }
  std::vector<int> newOrder;
  int start = 0;
  for (int i = 0; i <= (int)orderStr.length(); i++) {
    if (i == (int)orderStr.length() || orderStr[i] == ',') {
      int idx = orderStr.substring(start, i).toInt();
      if (idx >= 0 && idx < (int)accounts.size()) newOrder.push_back(idx);
      start = i + 1;
    }
  }
  if ((int)newOrder.size() == (int)accounts.size()) {
    std::vector<Account> reordered;
    for (int i : newOrder) reordered.push_back(accounts[i]);
    accounts = reordered;
    saveAccounts();
    currentAccIdx = 0;
  }
  server.send(200, "text/plain", "OK");
}

void handleWebEdit() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  int idx = server.arg("i").toInt();
  if (idx < 0 || idx >= (int)accounts.size()) {
    server.sendHeader("Location","/manage",true); server.send(302,"",""); return;
  }
  Account& a = accounts[idx];
  String csrf = getCsrfToken();
  String h = htmlHead("Edit Account");
  h += "<h2>Edit Account</h2><div class='card'>"
       "<form action='/update' method='POST'>"
       "<input type='hidden' name='_csrf' value='" + csrf + "'>"
       "<input type='hidden' name='i' value='" + String(idx) + "'>"
       "Label: <input name='l' value='" + escHtml(decrypt(a.lb)) + "' required maxlength='32'>"
       "TOTP: <input name='s' value='" + escHtml(decrypt(a.sc)) + "' maxlength='105'>"
       "Username: <input name='u' value='" + escHtml(decrypt(a.un)) + "' maxlength='64'>"
       "Password: <input name='p' type='password' value='" + escHtml(decrypt(a.pw)) + "' maxlength='64'>"
       "<button type='submit' class='btn-ok btn-full'>Update</button>"
       "</form></div><a href='/manage'>&#8592; Back</a></body></html>";
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebUpdate() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  if (!isValidTotpSecret(server.arg("s"))) {
    server.sendHeader("Location", "/manage", true); server.send(302, "", ""); return;
  }
  int idx = server.arg("i").toInt();
  if (idx >= 0 && idx < (int)accounts.size()) {
    String secret = normalizeTotpSecret(server.arg("s"));
    accounts[idx] = {encrypt(server.arg("l")), encrypt(secret),
                     encrypt(server.arg("u")), encrypt(server.arg("p"))};
    saveAccounts();
  }
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

void handleWebAdd() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  if (!isValidTotpSecret(server.arg("s"))) {
    server.sendHeader("Location", "/manage", true); server.send(302, "", ""); return;
  }
  if ((int)accounts.size() < MAX_ACCOUNTS) {
    String secret = normalizeTotpSecret(server.arg("s"));
    accounts.push_back({encrypt(server.arg("l")), encrypt(secret),
                        encrypt(server.arg("u")), encrypt(server.arg("p"))});
    saveAccounts();
  }
  server.sendHeader("Location", "/manage", true); server.send(302,"","");
}

// N3: 改PIN兩步流程
void handleWebChangePin() {
  if (!checkSession()) { server.sendHeader("Location","/",true); server.send(302,"",""); return; }
  String csrf = getCsrfToken();
  // step參數：1=驗證舊PIN, 2=輸入新PIN, 3=確認新PIN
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
         "if(op.length!==4){alert('Enter 4 chars');return;}"
         "fetch('/verifyoldpin',{method:'POST',"
         "  headers:{'Content-Type':'application/x-www-form-urlencoded'},"
         "  body:'pin='+op+'&_csrf=" + csrf + "'})"
         ".then(r=>r.json()).then(d=>{"
         "  if(d.ok){location.href='/changepin?step=2';}"
         "  else{document.getElementById('errMsg').innerText='Wrong PIN';"
         "    _p_op=[];_upd_op();}});}"
         "</script>"
         "</div><a href='/manage'>&#8592; Back</a></body></html>";
  } else if (step == "2") {
    if (strcmp(pinChangeSession, webSessionToken) != 0 ||
        !isLockActive(pinChangeSessExpiry, millis())) {
      pinChangeSession[0] = '\0';
      server.sendHeader("Location","/changepin",true); server.send(302,"",""); return;
    }
    h += "<h2>Change PIN</h2><hr><div class='card'>"
         "<p style='color:var(--sub);'>Enter new PIN</p>";
    h += pinInputWidget("np", "npd", "submitStep2()");
    h += "<script>"
         "function submitStep2(){"
         "var np=document.getElementById('np').value.toUpperCase();"
         "if(np.length!==4){alert('Enter 4 chars');return;}"
         // 暫存到sessionStorage，進入第二步
         "sessionStorage.setItem('newpin',np);"
         "location.href='/changepin?step=3';}"
         "</script>"
         "</div><a href='/manage'>&#8592; Back</a></body></html>";
  } else {
    if (strcmp(pinChangeSession, webSessionToken) != 0 ||
        !isLockActive(pinChangeSessExpiry, millis())) {
      pinChangeSession[0] = '\0';
      server.sendHeader("Location","/changepin",true); server.send(302,"",""); return;
    }
    h += "<h2>Change PIN</h2><hr><div class='card'>"
         "<p style='color:var(--sub);'>Confirm new PIN</p>";
    h += pinInputWidget("cp", "cpd", "submitStep2()");
    h += "<div class='msg-error' id='errMsg'></div>"
         "<script>"
         "function submitStep2(){"
         "var np=sessionStorage.getItem('newpin')||'';"
         "var cp=document.getElementById('cp').value.toUpperCase();"
         "if(cp.length!==4){alert('Enter 4 chars');return;}"
         "if(np!==cp){"
         "  document.getElementById('errMsg').innerText='PINs do not match. Try again.';"
         "  _p_cp=[];_upd_cp();return;}"
         "fetch('/updatepin',{method:'POST',"
         "  headers:{'Content-Type':'application/x-www-form-urlencoded'},"
         "  body:'np='+np+'&cp='+cp+'&_csrf=" + csrf + "'})"
         ".then(r=>r.json()).then(d=>{"
         "  if(d.ok){sessionStorage.removeItem('newpin');"
         "    alert('PIN updated!');location.href='/manage';}"
         "  else{"
         "    document.getElementById('errMsg').innerText='Invalid chars. Use 1/2/3/A/B/C';"
         "    _p_cp=[];_upd_cp();}});}"
         "</script>"
         "</div><a href='/changepin'>&#8592; Re-enter new PIN</a></body></html>";
  }
  server.send(200, "text/html; charset=utf-8", h);
}

void handleWebVerifyOldPin() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  if (verifyPinString(server.arg("pin"))) {
    strncpy(pinChangeSession, webSessionToken, 16);
    pinChangeSession[16] = '\0';
    pinChangeSessExpiry = millis() + PIN_CHANGE_SESS_MS;
    server.send(200, "application/json", "{\"ok\":true}");
  } else {
    server.send(200, "application/json", "{\"ok\":false}");
  }
}

void handleWebUpdatePin() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  if (strcmp(pinChangeSession, webSessionToken) != 0 ||
      !isLockActive(pinChangeSessExpiry, millis())) {
    pinChangeSession[0] = '\0';
    server.send(403, "", ""); return;
  }
  pinChangeSession[0] = '\0';
  pinChangeSessExpiry = 0;
  String np = server.arg("np"); np.toUpperCase();
  String cp = server.arg("cp"); cp.toUpperCase();
  bool valid = (np.length() == PIN_LEN && np == cp);
  if (valid) {
    for (int i = 0; i < PIN_LEN; i++) {
      char c = np[i];
      if (c!='1'&&c!='2'&&c!='3'&&c!='A'&&c!='B'&&c!='C') { valid=false; break; }
    }
  }
  if (valid) {
    setNewPin(np.c_str());
    saveConfig();
    server.send(200, "application/json", "{\"ok\":true}");
  } else {
    server.send(200, "application/json", "{\"ok\":false}");
  }
}

// F4: 上移路由
void handleWebMoveUp() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  int idx = server.arg("i").toInt();
  if (idx > 0 && idx < (int)accounts.size()) {
    std::swap(accounts[idx], accounts[idx-1]);
    if (currentAccIdx == idx) currentAccIdx = idx - 1;
    else if (currentAccIdx == idx - 1) currentAccIdx = idx;
    saveAccounts();
  }
  server.send(200, "text/plain", "OK");
}

// F4: 下移路由
void handleWebMoveDown() {
  if (!checkCsrf()) { server.send(403, "", ""); return; }
  int idx = server.arg("i").toInt();
  if (idx >= 0 && idx < (int)accounts.size() - 1) {
    std::swap(accounts[idx], accounts[idx+1]);
    if (currentAccIdx == idx) currentAccIdx = idx + 1;
    else if (currentAccIdx == idx + 1) currentAccIdx = idx;
    saveAccounts();
  }
  server.send(200, "text/plain", "OK");
}

void setupWebServer() {
  WiFi.softAP("SKey-Admin", wifiPassword);
  dnsServer.start(53, "*", WiFi.softAPIP());
  const char* hdrs[] = {"Cookie"};
  server.collectHeaders(hdrs, 1);
  server.on("/",          handleWebRoot);
  server.on("/auth",      HTTP_POST, handleWebAuth);
  server.on("/manage",    handleWebManage);
  server.on("/logout",    handleWebLogout);
  server.on("/set_time",  HTTP_POST, handleWebSetTime);
  server.on("/del",       HTTP_POST, handleWebDel);
  server.on("/moveup",    HTTP_POST, handleWebMoveUp);    // F4: 新增
  server.on("/movedown",  HTTP_POST, handleWebMoveDown);  // F4: 新增
  server.on("/reorder",   HTTP_POST, handleWebReorder);
  server.on("/edit",      handleWebEdit);
  server.on("/update",    HTTP_POST, handleWebUpdate);
  server.on("/add",       HTTP_POST, handleWebAdd);
  server.on("/changepin", handleWebChangePin);
  server.on("/verifyoldpin", HTTP_POST, handleWebVerifyOldPin);
  server.on("/updatepin", HTTP_POST, handleWebUpdatePin);
  server.onNotFound([](){
    server.sendHeader("Location","/",true); server.send(302,"","");
  });
  server.begin();
}

// ============================================================
// 19. Setup
// ============================================================
void setup() {
  DBG_BEGIN();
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
  loadFailCounts();
  applyBrightness();
  generateWifiPassword();
  loadAccounts();
  USB.productName("SKey Pro"); USB.manufacturerName("SKey");
  USB.begin(); Keyboard.begin();
  pixel.begin();
  feedback(300, 0x00FF00);
  if (!cfg.isInitialized) currentMode = MODE_FIRST_BOOT;
}

// ============================================================
// 20. Loop
// ============================================================
void loop() {
  // N1: Config模式只在指定間隔更新OLED，讓WebServer有更多時間
  bool shouldUpdateOled = true;
  if (currentMode == MODE_CONFIG) {
    dnsServer.processNextRequest();
    server.handleClient();
    shouldUpdateOled = (millis() - lastOledUpdate) >= CONFIG_OLED_INTERVAL;
    if (shouldUpdateOled) lastOledUpdate = millis();
  }

  ButtonEvt e = getButton();

  // ── S4: 全域鎖定（溢出安全寫法）──────────────────────────────
  unsigned long now_ms = millis();
  bool pinTimeLocked = isLockActive(pinLockUntil, now_ms);
  bool rcTimeLocked  = isLockActive(rcLockUntil, now_ms);

  if (!pinTimeLocked && pinLockUntil != 0) {
    pinLockUntil = 0;
    pinLockEndEpoch = 0;
    saveFailCounts();
  }
  if (!rcTimeLocked && rcLockUntil != 0) {
    rcLockUntil = 0;
    rcLockEndEpoch = 0;
    saveFailCounts();
  }

  // S4: 永久鎖定畫面
  if (pinLocked || currentMode == MODE_PIN_LOCKED) {
    currentMode = MODE_PIN_LOCKED;
    if (shouldUpdateOled) {
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      u8g2.drawStr(8, 18, "DEVICE LOCKED");
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(4, 34, "Too many wrong PINs");
      u8g2.drawStr(4, 48, "Use Recovery Code");
      u8g2.drawStr(4, 62, "K3-hold: Enter RC");
      u8g2.sendBuffer();
    }
    if (e.val == 'C') {
      currentMode = MODE_RECOVERY_INPUT;
      memset(rcBuf,0,sizeof(rcBuf)); rcBufIdx=0;
      pinLastCharTime=0; pinInputStart=millis();
    }
    delay(100); return;
  }

  // S4: RC 待清除確認畫面
  if (rcWipePending || currentMode == MODE_RC_WIPE) {
    currentMode = MODE_RC_WIPE;
    if (shouldUpdateOled) {
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      u8g2.drawStr(4, 16, "!! WARNING !!");
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(4, 30, "50 RC failures");
      u8g2.drawStr(4, 42, "Hold K1+K3 5sec");
      u8g2.drawStr(4, 54, "to wipe device");
      u8g2.drawStr(4, 63, "Any other key: cancel");
      u8g2.sendBuffer();
    }
    // K1+K3 長按 5 秒確認清除
    static unsigned long wipeHoldStart = 0;
    bool k1held = (digitalRead(PIN_K1) == LOW);
    bool k3held = (digitalRead(PIN_K3) == LOW);
    if (k1held && k3held) {
      if (wipeHoldStart == 0) wipeHoldStart = millis();
      if (millis() - wipeHoldStart > 5000) {
        Preferences prefs; prefs.begin("skey",false); prefs.clear(); prefs.end();
        LittleFS.format(); ESP.restart();
      }
    } else {
      if (wipeHoldStart > 0) {
        // 放開了，取消
        wipeHoldStart = 0;
        if (e.val != KEY_VAL_NONE) {
          rcWipePending = false; saveFailCounts();
          currentMode = MODE_BROWSE;
        }
      }
    }
    delay(100); return;
  }

  // S4: 時間鎖定（非永久）
  if (pinTimeLocked && currentMode != MODE_RECOVERY_INPUT) {
    if (shouldUpdateOled) {
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      long rem = (long)(pinLockUntil - now_ms) / 1000;
      char buf[28]; sprintf(buf, "Locked %lds", rem);
      int bw = u8g2.getStrWidth(buf);
      u8g2.drawStr((128-bw)/2, 28, buf);
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.drawStr(8, 42, "Too many wrong PINs");
      u8g2.drawStr(4, 56, "K3-hold: Recovery Code");
      u8g2.sendBuffer();
    }
    if (e.val == 'C') {
      currentMode = MODE_RECOVERY_INPUT;
      memset(rcBuf,0,sizeof(rcBuf)); rcBufIdx=0;
      pinLastCharTime=0; pinInputStart=millis();
    }
    delay(200); return;
  }

  // S4: RC 時間鎖定
  if (rcTimeLocked && currentMode == MODE_RECOVERY_INPUT) {
    if (shouldUpdateOled) {
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_helvB10_tr);
      long rem = (long)(rcLockUntil - now_ms) / 1000;
      char buf[28]; sprintf(buf, "RC Locked %lds", rem);
      int bw = u8g2.getStrWidth(buf);
      u8g2.drawStr((128-bw)/2, 32, buf);
      u8g2.sendBuffer();
    }
    delay(200); return;
  }

  // ── PIN 超時 ────────────────────────────────────────────────
  bool inPinMode = (currentMode == MODE_PIN_VERIFY   ||
                    currentMode == MODE_PIN_SETTING   ||
                    currentMode == MODE_FACTORY_PIN   ||
                    currentMode == MODE_PIN_NEW        ||
                    currentMode == MODE_PIN_CONFIRM    ||
                    currentMode == MODE_RECOVERY_INPUT);
  if (inPinMode && (millis() - pinInputStart) > PIN_TIMEOUT_MS) {
    feedback(200, 0xFF6600);
    currentMode = MODE_BROWSE;
    clearPinBuf();
    memset(rcBuf, 0, sizeof(rcBuf)); rcBufIdx = 0;
    return;
  }

  if (currentMode == MODE_WEB_CONNECTED &&
      (millis() - webConnectedTime) > WEB_CONNECTED_MS) {
    currentMode = MODE_CONFIG;
  }

  if (currentMode == MODE_FILL_DONE) {
    if ((millis() - fillDoneTime) > FILL_DONE_MS || e.val != KEY_VAL_NONE) {
      currentMode = MODE_BROWSE;
    }
  }

  // ════════════════════════════════════════════════════════════
  switch (currentMode) {

  case MODE_FIRST_BOOT:
    if (s_recoveryCode.isEmpty()) {
      s_recoveryCode = generateRecoveryCode(); s_rcShown = false;
    }
    if (s_rcShown && e.val != KEY_VAL_NONE) {
      String hashed = sha256Hex(s_recoveryCode);
      strncpy(cfg.recoveryHash, hashed.c_str(), 64); cfg.recoveryHash[64]='\0';
      s_recoveryCode = "";
      currentMode = MODE_SET_PIN; clearPinBuf();
    }
    if (!s_rcShown) s_rcShown = true;
    break;

  case MODE_SET_PIN:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val);
    } else if (e.val==KEY_VAL_DEL) {
      pinBufDelChar();
    } else if (e.val==KEY_VAL_BACK) {
      currentMode=MODE_FIRST_BOOT; s_rcShown=false; clearPinBuf();
    }
    if (pinBufIdx==PIN_LEN) {
      strncpy(pinNewBuf,pinBuf,PIN_LEN); pinNewBuf[PIN_LEN]='\0';
      currentMode=MODE_SET_PIN_CONF; clearPinBuf();
    }
    break;

  case MODE_SET_PIN_CONF:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val);
    } else if (e.val==KEY_VAL_DEL) {
      pinBufDelChar();
    } else if (e.val==KEY_VAL_BACK) {
      currentMode=MODE_SET_PIN; clearPinBuf();
    }
    if (pinBufIdx==PIN_LEN) {
      if (strncmp(pinBuf,pinNewBuf,PIN_LEN)==0) {
        setNewPin(pinBuf);                  // S1: hash+salt
        cfg.isInitialized=true; saveConfig();
        notePinSuccess();
        feedback(300,0x00FF00); currentMode=MODE_BROWSE;
      } else { feedback(500,0xFF0000); currentMode=MODE_SET_PIN; }
      clearPinBuf(); memset(pinNewBuf,0,sizeof(pinNewBuf));
    }
    break;

  case MODE_RECOVERY_INPUT:
    if (isPinChar(e.val)) {
      if (rcBufIdx < RECOVERY_LEN) {
        rcBuf[rcBufIdx++]=(char)e.val; rcBuf[rcBufIdx]='\0';
        pinLastCharTime=millis(); feedback(20,0);
      }
    } else if (e.val==KEY_VAL_DEL && rcBufIdx>0) {
      rcBuf[--rcBufIdx]='\0'; pinLastCharTime=0;
    } else if (e.val==KEY_VAL_BACK) {
      memset(rcBuf,0,sizeof(rcBuf)); rcBufIdx=0;
      currentMode=(pinLocked ? MODE_PIN_LOCKED : MODE_BROWSE);
    }
    if (rcBufIdx==RECOVERY_LEN) {
      if (sha256Hex(String(rcBuf))==String(cfg.recoveryHash)) {
        // RC 成功
        noteRcSuccess();
        memset(rcBuf,0,sizeof(rcBuf)); rcBufIdx=0;
        currentMode=MODE_SET_PIN; clearPinBuf(); feedback(300,0x00FF00);
      } else {
        // S4: RC 失敗計數
        noteRcFailure();
        if (rcWipePending) currentMode = MODE_RC_WIPE;
        feedback(500,0xFF0000);
        memset(rcBuf,0,sizeof(rcBuf)); rcBufIdx=0; pinLastCharTime=0;
      }
    }
    break;

  case MODE_BROWSE:
    if (e.val==KEY_VAL_COMBO) {
      sysMenuSel=0; sysMenuEditing=false;
      currentMode=MODE_SYS_MENU; feedback(60,0x00FFFF);
    } else if (e.val=='1') {
      // B4: 只有多於1個帳號才震動
      if ((int)accounts.size() > 1) {
        currentAccIdx=(currentAccIdx-1+(int)accounts.size())%(int)accounts.size();
        feedback(30,0);
      }
    } else if (e.val=='2') {
      if ((int)accounts.size() > 1) {
        currentAccIdx=(currentAccIdx+1)%(int)accounts.size();
        feedback(30,0);
      }
    } else if (e.val=='3'||e.val=='A'||e.val=='B'||e.val=='C') {
      // B2: 空帳號攔截
      if (accounts.empty()) {
        feedback(200,0xFF6600); // 提示無帳號
      } else {
        fillMenuSel=0; currentMode=MODE_FILL_MENU; feedback(60,0x0000FF);
      }
    } else if (e.val==KEY_VAL_BACK) {
      currentMode=MODE_CONFIG; setupWebServer(); feedback(100,0x00FF00);
    }
    break;

  case MODE_FILL_MENU:
    if (e.val=='1') fillMenuSel=(fillMenuSel-1+FILL_MENU_COUNT)%FILL_MENU_COUNT;
    else if (e.val=='2') fillMenuSel=(fillMenuSel+1)%FILL_MENU_COUNT;
    else if (e.val=='3') {
      activeFill=(FillMode)fillMenuSel;
      currentMode=MODE_PIN_VERIFY; clearPinBuf(); feedback(60,0x0000FF);
    } else if (e.val==KEY_VAL_BACK) { currentMode=MODE_BROWSE; }
    break;

  case MODE_PIN_VERIFY:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val); feedback(20,0);
    } else if (e.val==KEY_VAL_DEL) {
      pinBufDelChar();
    } else if (e.val==KEY_VAL_BACK) {
      currentMode=MODE_FILL_MENU; clearPinBuf(); break;
    }
    if (pinBufIdx==PIN_LEN) {
      if (verifyPin()) {
        notePinSuccess(); feedback(200,0x00FF00);
        const char* modeNames[4]={"Password","Acct+PW(Ent)","Acct+PW(Tab)","TOTP"};
        fillDoneMode=modeNames[(int)activeFill];
        fillDoneLabel="";
        if (!accounts.empty() && currentAccIdx<(int)accounts.size()) {
          Account& acc=accounts[currentAccIdx];
          fillDoneLabel=decrypt(acc.lb);
          switch(activeFill) {
            case FILL_PW_ONLY:
              sendStringReliable(decrypt(acc.pw));
              Keyboard.write(KEY_RETURN); break;
            case FILL_AC_PW_ENTER:
              sendStringReliable(decrypt(acc.un));
              Keyboard.write(KEY_RETURN); delay(KBD_ENTER_DELAY_MS);
              sendStringReliable(decrypt(acc.pw));
              Keyboard.write(KEY_RETURN); break;
            case FILL_AC_PW_TAB:
              sendStringReliable(decrypt(acc.un));
              Keyboard.write(KEY_TAB); delay(KBD_TAB_DELAY_MS);
              sendStringReliable(decrypt(acc.pw));
              Keyboard.write(KEY_RETURN); break;
            case FILL_TOTP: {
              String code;
              if (makeTotpCode(decrypt(acc.sc), rtcEpochNow(), code)) {
                sendStringReliable(code, 25);
                Keyboard.write(KEY_RETURN);
              } else {
                feedback(200, 0xFF0000);
              }
              break;
            }
          }
        }
        fillDoneTime=millis(); currentMode=MODE_FILL_DONE;
      } else {
        // S4: PIN 失敗遞增鎖定
        notePinFailure();
        if (pinLocked) currentMode = MODE_PIN_LOCKED;
        else feedback(500,0xFF0000);
      }
      clearPinBuf();
    }
    break;

  case MODE_FILL_DONE:
    break;

  case MODE_SYS_MENU:
    if (!sysMenuEditing) {
      if (e.val=='1') sysMenuSel=(sysMenuSel-1+SYS_MENU_COUNT)%SYS_MENU_COUNT;
      else if (e.val=='2') sysMenuSel=(sysMenuSel+1)%SYS_MENU_COUNT;
      else if (e.val=='3') {
        if (sysMenuSel==0) { sysMenuEditing=true; sysEditBackupVal=cfg.brightness; }
        else if (sysMenuSel==1) { sysMenuEditing=true; sysEditBackupVal=cfg.vibration; }
        else if (sysMenuSel==2) {
          currentMode=MODE_RECOVERY_INPUT;
          memset(rcBuf,0,sizeof(rcBuf)); rcBufIdx=0;
          pinLastCharTime=0; pinInputStart=millis();
        }
        else if (sysMenuSel==3) { currentMode=MODE_PIN_SETTING; clearPinBuf(); }
        else if (sysMenuSel==4) { currentMode=MODE_FACTORY_PIN; clearPinBuf(); }
      } else if (e.val==KEY_VAL_BACK) { saveConfig(); currentMode=MODE_BROWSE; }
    } else {
      uint8_t& val=(sysMenuSel==0)?cfg.brightness:cfg.vibration;
      if (e.val=='1' && val<BRIGHT_LEVELS-1) {
        val++; if (sysMenuSel==0) applyBrightness(); feedback(20,0);
      } else if (e.val=='2' && val>0) {
        val--; if (sysMenuSel==0) applyBrightness(); feedback(20,0);
      } else if (e.val=='3') {
        saveConfig(); sysMenuEditing=false; feedback(100,0x00FF00);
      } else if (e.val==KEY_VAL_BACK) {
        if (sysMenuSel==0) { cfg.brightness=sysEditBackupVal; applyBrightness(); }
        else cfg.vibration=sysEditBackupVal;
        sysMenuEditing=false; feedback(50,0xFF6600);
      }
    }
    break;

  case MODE_PIN_SETTING:
    if (isPinChar(e.val)) { pinBufAddChar((char)e.val); }
    else if (e.val==KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val==KEY_VAL_BACK) { currentMode=MODE_SYS_MENU; clearPinBuf(); break; }
    if (pinBufIdx==PIN_LEN) {
      if (verifyPin()) {
        notePinSuccess();
        currentMode=MODE_PIN_NEW; clearPinBuf(); feedback(100,0x00FF00);
      } else {
        notePinFailure();
        if (pinLocked) currentMode=MODE_PIN_LOCKED;
        else feedback(500,0xFF0000);
        clearPinBuf();
      }
    }
    break;

  case MODE_PIN_NEW:
    if (isPinChar(e.val)) { pinBufAddChar((char)e.val); }
    else if (e.val==KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val==KEY_VAL_BACK) { currentMode=MODE_SYS_MENU; clearPinBuf(); break; }
    if (pinBufIdx==PIN_LEN) {
      strncpy(pinNewBuf,pinBuf,PIN_LEN); pinNewBuf[PIN_LEN]='\0';
      currentMode=MODE_PIN_CONFIRM; clearPinBuf();
    }
    break;

  case MODE_PIN_CONFIRM:
    if (isPinChar(e.val)) { pinBufAddChar((char)e.val); }
    else if (e.val==KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val==KEY_VAL_BACK) { currentMode=MODE_PIN_NEW; clearPinBuf(); break; }
    if (pinBufIdx==PIN_LEN) {
      if (strncmp(pinBuf,pinNewBuf,PIN_LEN)==0) {
        setNewPin(pinBuf);              // S1: hash+salt
        notePinSuccess();
        saveConfig(); feedback(300,0x00FF00); currentMode=MODE_BROWSE;
      } else { feedback(500,0xFF0000); currentMode=MODE_PIN_NEW; }
      clearPinBuf(); memset(pinNewBuf,0,sizeof(pinNewBuf));
    }
    break;

  case MODE_FACTORY_PIN:
    if (isPinChar(e.val)) {
      pinBufAddChar((char)e.val);
    } else if (e.val==KEY_VAL_DEL) { pinBufDelChar(); }
    else if (e.val==KEY_VAL_BACK) { currentMode=MODE_SYS_MENU; clearPinBuf(); break; }
    if (pinBufIdx==PIN_LEN) {
      if (verifyPin()) {
        Preferences prefs; prefs.begin("skey", false); prefs.clear(); prefs.end();
        LittleFS.format(); feedback(500,0xFF0000); ESP.restart();
      } else {
        notePinFailure();
        if (pinLocked) currentMode=MODE_PIN_LOCKED;
        else { feedback(500,0xFF0000); currentMode=MODE_SYS_MENU; }
      }
      clearPinBuf();
    }
    break;

  case MODE_CONFIG:
    // N1: handleClient在loop頂部已處理
    if (e.val==KEY_VAL_BACK||e.val==KEY_VAL_DEL) {
      dnsServer.stop(); WiFi.softAPdisconnect(true);
      webSessionValid=false; currentMode=MODE_BROWSE; feedback(100,0xFF0000);
    }
    break;

  case MODE_WEB_CONNECTED:
    // 超時在狀態機前已處理
    break;

  default: currentMode=MODE_BROWSE; break;
  }

  // ── 繪製（統一在此，B3修復）────────────────────────────────
  if (!shouldUpdateOled) return;  // N1: Config模式節流

  u8g2.clearBuffer();
  switch (currentMode) {
    case MODE_BROWSE:         drawBrowse();                           break;
    case MODE_FILL_MENU:      drawFillMenu();                         break;
    case MODE_FILL_DONE:      drawFillDone();                         break;
    case MODE_SYS_MENU:       drawSysMenu();                          break;
    case MODE_CONFIG:         drawConfig();                           break;
    case MODE_WEB_CONNECTED:  drawWebConnected();                     break;
    case MODE_FIRST_BOOT:     drawFirstBoot(s_recoveryCode);          break;
    case MODE_SET_PIN:        drawPinInput("SET PIN",      true);     break;
    case MODE_SET_PIN_CONF:   drawPinInput("CONFIRM PIN",  true);     break;
    case MODE_PIN_VERIFY:     drawPinInput("VERIFY PIN",   true);     break; // F2: 顯示3秒後遮蔽
    case MODE_PIN_SETTING:    drawPinInput("CURRENT PIN",  true);     break; // F2: 同上
    case MODE_PIN_NEW:        drawPinInput("NEW PIN",      true);     break;
    case MODE_PIN_CONFIRM:    drawPinInput("CONFIRM NEW",  true);     break;
    case MODE_FACTORY_PIN:    drawPinInput("CONFIRM RST",  true);     break; // F2: 同上
    case MODE_RECOVERY_INPUT: drawRecoveryInput();                     break;
    default: break;
  }
  u8g2.sendBuffer();
}
