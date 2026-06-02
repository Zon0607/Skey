/*
 * SKey Pro v11.0 - Multi-Mode Login & Security
 * -------------------------------------------------------------------
 * [更新日誌]
 * 1. 登入模式 A (K3): 短按 PW / 長按 AC + PW (T-E 模式: 用 Tab 切換)。
 * 2. 登入模式 B (K4): 長按 AC + PW (E-E 模式: 用 Enter 切換)。
 * 3. UI 提示：將模式說明移至 PIN 驗證畫面，主畫面保持純淨。
 * 4. QR Code：維持 WiFi 自動連線內容，位置微調為向上 1 像素。
 * 5. 安全與校時：維持 AES-256 加密與網頁載入自動同步時間。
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

// --- 全域定義 ---
enum PressType { NONE, SHORT, LONG };
struct ButtonEvt { int pin; PressType type; };
enum FillMode { MODE_PW_ONLY, MODE_AC_PW_TAB, MODE_AC_PW_ENTER };

// --- 硬體引腳 ---
#define PIN_SDA 9
#define PIN_SCL 10
#define PIN_K1 15
#define PIN_K2 16
#define PIN_K3 17
#define PIN_K4 18
#define PIN_MOTOR 4
#define PIN_RGB_LED 48

// --- 物件初始化 ---
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, /* reset=*/ U8X8_PIN_NONE);
RTC_DS3231 rtc;
USBHIDKeyboard Keyboard;
Adafruit_NeoPixel pixel(1, PIN_RGB_LED, NEO_GRB + NEO_KHZ800);
WebServer server(80);
DNSServer dnsServer;

// --- 系統變數 ---
enum SystemMode { MODE_BROWSE, MODE_PIN_VERIFY, MODE_CONFIG };
SystemMode currentMode = MODE_BROWSE;
FillMode activeFillMode = MODE_PW_ONLY;

struct Account {
  String lb, sc, un, pw;
};
std::vector<Account> accounts;
int currentAccIdx = 0; 
char deviceMasterKey[33] = "SKeyUltimateSecureKey256Bit_v107"; 

// PIN 狀態
int pinInput[4] = {0, 0, 0, 0};
int pinIdx = 0;
const int MASTER_PIN_SEQ[4] = {1, 1, 2, 1}; 

// --- 1. 加密與解碼工具 ---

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
  if (p == "" || strlen(k) < 32) return "";
  int len = p.length(), n = len / 16 + 1;
  uint8_t in[n * 16]; memset(in, n * 16 - len, n * 16); memcpy(in, p.c_str(), len);
  mbedtls_aes_context aes; mbedtls_aes_init(&aes); 
  mbedtls_aes_setkey_enc(&aes, (uint8_t*)k, 256);
  uint8_t out[n * 16]; 
  for (int i = 0; i < n; i++) mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, in + (i * 16), out + (i * 16));
  mbedtls_aes_free(&aes); return base64Encode(out, n * 16);
}

String decrypt(String c, char *k) {
  if (c == "" || strlen(k) < 32) return "";
  String db = base64Decode(c); int len = db.length(); if (len % 16 != 0) return "";
  mbedtls_aes_context aes; mbedtls_aes_init(&aes); 
  mbedtls_aes_setkey_dec(&aes, (uint8_t*)k, 256);
  uint8_t o[len + 1]; memset(o, 0, len + 1);
  for (int i = 0; i < len / 16; i++) mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, (uint8_t*)db.c_str() + (i * 16), o + (i * 16));
  mbedtls_aes_free(&aes); int pad = o[len - 1];
  return (pad > 0 && pad <= 16) ? String((char*)o).substring(0, len - pad) : String((char*)o);
}

int b32Decode(String s, uint8_t* out, int maxLen) {
  const char* b = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  uint32_t v = 0; int bits = 0, cnt = 0;
  s.toUpperCase();
  for (int i = 0; i < (int)s.length(); i++) {
    char c = s[i]; if (c == ' ' || c == '-' || c == '=') continue;
    const char* p = strchr(b, c);
    if (p) {
      v = (v << 5) | (p - b); bits += 5;
      if (bits >= 8) { if (cnt < maxLen) out[cnt++] = (v >> (bits - 8)) & 0xFF; bits -= 8; }
    }
  }
  return cnt;
}

// --- 2. 硬體反饋 ---

void feedback(int ms, uint32_t color) {
  digitalWrite(PIN_MOTOR, HIGH);
  if (color != 0) { pixel.setPixelColor(0, color); pixel.show(); }
  delay(ms);
  digitalWrite(PIN_MOTOR, LOW);
  pixel.setPixelColor(0, 0); pixel.show();
}

ButtonEvt getButton() {
  int ps[] = {PIN_K1, PIN_K2, PIN_K3, PIN_K4};
  for (int i = 0; i < 4; i++) {
    if (digitalRead(ps[i]) == LOW) {
      unsigned long start = millis();
      bool isLong = false;
      while (digitalRead(ps[i]) == LOW) {
        if (millis() - start > 600 && !isLong) { feedback(40, 0x333333); isLong = true; }
        delay(10);
      }
      return {ps[i], isLong ? LONG : SHORT};
    }
  }
  return {-1, NONE};
}

// --- 3. 檔案與網頁 (全自動校時) ---

void loadAccounts() {
  accounts.clear();
  if (!LittleFS.exists("/vault.json")) return;
  File f = LittleFS.open("/vault.json", "r");
  JsonDocument doc; deserializeJson(doc, f);
  JsonArray arr = doc.as<JsonArray>();
  for (JsonObject o : arr) {
    accounts.push_back({o["lb"], o["sc"], o["un"], o["pw"]});
  }
  f.close();
}

void saveAccounts() {
  File f = LittleFS.open("/vault.json", "w");
  JsonDocument doc; JsonArray arr = doc.to<JsonArray>();
  for (auto &a : accounts) {
    JsonObject o = arr.add<JsonObject>();
    o["lb"] = a.lb; o["sc"] = a.sc; o["un"] = a.un; o["pw"] = a.pw;
  }
  serializeJson(doc, f); f.close();
}

void setupWebServer() {
  WiFi.softAP("SKey-Admin", "12345678");
  dnsServer.start(53, "*", WiFi.softAPIP());

  server.on("/", []() {
    String h = "<html><head><meta name='viewport' content='width=device-width, initial-scale=1.0'><style>";
    h += "body{font-family:sans-serif;background:#f4f4f9;padding:15px;}";
    h += "div.acc{background:white;padding:12px;margin-bottom:12px;border-radius:8px;box-shadow:0 2px 4px rgba(0,0,0,0.1);}";
    h += "input{width:100%;padding:10px;margin:8px 0;border:1px solid #ddd;border-radius:4px;}";
    h += "button{padding:10px 15px;border:none;border-radius:4px;cursor:pointer;margin-right:5px;}";
    h += ".btn-save{background:#28a745;color:white;width:100%;font-size:16px;}";
    h += "</style>";
    h += "<script>window.onload=function(){if(!sessionStorage.getItem('synced')){fetch('/set_time?t='+Math.floor(Date.now()/1000)).then(()=>sessionStorage.setItem('synced','true'));}};</script>";
    h += "</head><body><h2>SKey Management</h2><p style='font-size:10px;color:gray;'>Time auto-synced.</p><hr>";
    
    for (int i = 0; i < (int)accounts.size(); i++) {
      h += "<div class='acc'><b>" + decrypt(accounts[i].lb, deviceMasterKey) + "</b><br>";
      h += "<small>" + decrypt(accounts[i].un, deviceMasterKey) + "</small><br><br>";
      h += "<button onclick=\"location.href='/edit?i=" + String(i) + "'\">Edit</button>";
      h += "<button style='background:#dc3545;color:white;' onclick=\"if(confirm('Del?'))location.href='/del?i=" + String(i) + "'\">Del</button></div>";
    }

    h += "<h3>Add New</h3><form action='/add' method='POST'>Label:<input name='l'><br>Secret:<input name='s'><br>User:<input name='u'><br>Pass:<input name='p' type='password'><br><button type='submit' class='btn-save'>Save</button></form></body></html>";
    server.send(200, "text/html", h);
  });

  server.on("/set_time", []() {
    if (server.hasArg("t")) { rtc.adjust(DateTime(server.arg("t").toInt())); server.send(200, "text/plain", "OK"); }
    else server.send(400, "text/plain", "Error");
  });

  server.on("/del", []() {
    int idx = server.arg("i").toInt();
    if (idx >= 0 && idx < (int)accounts.size()) accounts.erase(accounts.begin() + idx);
    saveAccounts(); server.sendHeader("Location", "/", true); server.send(302, "text/plain", "");
  });

  server.on("/edit", []() {
    int idx = server.arg("i").toInt();
    if (idx < 0 || idx >= (int)accounts.size()) { server.sendHeader("Location", "/", true); server.send(302, "text/plain", ""); return; }
    Account &a = accounts[idx];
    String h = "<html><head><meta name='viewport' content='width=device-width, initial-scale=1.0'></head><body>";
    h += "<h3>Edit</h3><form action='/update' method='POST'><input type='hidden' name='i' value='" + String(idx) + "'>";
    h += "Label:<input name='l' value='" + decrypt(a.lb, deviceMasterKey) + "'><br>";
    h += "Secret:<input name='s' value='" + decrypt(a.sc, deviceMasterKey) + "'><br>";
    h += "User:<input name='u' value='" + decrypt(a.un, deviceMasterKey) + "'><br>";
    h += "Pass:<input name='p' type='password' value='" + decrypt(a.pw, deviceMasterKey) + "'><br>";
    h += "<button type='submit'>Update</button></form></body></html>";
    server.send(200, "text/html", h);
  });

  server.on("/update", HTTP_POST, []() {
    int i = server.arg("i").toInt();
    if (i >= 0 && i < (int)accounts.size()) {
      accounts[i].lb = encrypt(server.arg("l"), deviceMasterKey); accounts[i].sc = encrypt(server.arg("s"), deviceMasterKey);
      accounts[i].un = encrypt(server.arg("u"), deviceMasterKey); accounts[i].pw = encrypt(server.arg("p"), deviceMasterKey);
      saveAccounts();
    }
    server.sendHeader("Location", "/", true); server.send(302, "text/plain", "");
  });

  server.on("/add", HTTP_POST, []() {
    Account na;
    na.lb = encrypt(server.arg("l"), deviceMasterKey); na.sc = encrypt(server.arg("s"), deviceMasterKey);
    na.un = encrypt(server.arg("u"), deviceMasterKey); na.pw = encrypt(server.arg("p"), deviceMasterKey);
    accounts.push_back(na); saveAccounts();
    server.sendHeader("Location", "/", true); server.send(302, "text/plain", "");
  });

  server.onNotFound([]() { server.sendHeader("Location", "/", true); server.send(302, "text/plain", ""); });
  server.begin();
}

// --- 4. 介面繪圖 ---

void drawBrowse() {
  if (accounts.empty()) { u8g2.setFont(u8g2_font_helvB12_tr); u8g2.drawStr(42, 38, "Empty"); return; }
  Account &a = accounts[currentAccIdx];
  String name = decrypt(a.lb, deviceMasterKey);
  String secret = decrypt(a.sc, deviceMasterKey);
  DateTime now = rtc.now();
  uint8_t sb[64]; int sl = b32Decode(secret, sb, 64);
  
  u8g2.drawRFrame(4, 4, 120, 56, 4);
  u8g2.setFont(u8g2_font_helvB10_tr);
  int w = u8g2.getStrWidth(name.c_str());
  u8g2.setCursor((128 - w) / 2, 22); u8g2.print(name);

  if (sl > 0) {
    TOTP totp(sb, sl);
    char* code = totp.getCode(now.unixtime());
    u8g2.setFont(u8g2_font_logisoso24_tn);
    u8g2.setCursor(18, 52); u8g2.print(code);
    u8g2.drawBox(8, 55, map(now.unixtime() % 30, 0, 30, 0, 112), 2);
  } else {
    u8g2.setFont(u8g2_font_6x10_tf); u8g2.drawStr(24, 45, "Invalid Key");
  }
  
  for(int i=0; i<(int)accounts.size(); i++) {
     if(i == currentAccIdx) u8g2.drawBox(118, 10 + i*4, 2, 2);
     else u8g2.drawPixel(118, 10 + i*4);
  }
}

void drawPinInput() {
  u8g2.setFont(u8g2_font_helvB10_tr);
  u8g2.drawStr(34, 18, "SECURITY");
  
  // 根據當前觸發模式顯示提示
  u8g2.setFont(u8g2_font_5x7_tf);
  switch(activeFillMode) {
    case MODE_PW_ONLY: u8g2.drawStr(45, 33, "Mode: PW"); break;
    case MODE_AC_PW_TAB: u8g2.drawStr(30, 33, "Mode: AC+PW (T-E)"); break;
    case MODE_AC_PW_ENTER: u8g2.drawStr(30, 33, "Mode: AC+PW (E-E)"); break;
  }

  for (int i = 0; i < 4; i++) {
    int x = 38 + i * 16;
    if (pinInput[i] == 0) u8g2.drawCircle(x + 3, 48, 3);
    else if (pinInput[i] == 1) u8g2.drawDisc(x + 3, 48, 3);
    else if (pinInput[i] == 2) u8g2.drawBox(x, 45, 7, 7);
  }
}

void drawQROptimized() {
  u8g2.setDrawColor(1); u8g2.drawBox(32, 0, 64, 64); 
  QRCode q; uint8_t qd[qrcode_getBufferSize(3)];
  qrcode_initText(&q, qd, 3, 0, "WIFI:S:SKey-Admin;T:WPA;P:12345678;;");
  int scale = 2;
  int offX = (128 - q.size * scale) / 2;
  int offY = (64 - q.size * scale) / 2 - 1; // 向上平移 1 像素
  u8g2.setDrawColor(0); 
  for (uint8_t y = 0; y < q.size; y++) {
    for (uint8_t x = 0; x < q.size; x++) {
      if (qrcode_getModule(&q, x, y)) u8g2.drawBox(offX + x*scale, offY + y*scale, scale, scale);
    }
  }
  u8g2.setDrawColor(1); 
}

// --- 5. 主程序 ---

void setup() {
  Serial.begin(921600);
  pinMode(PIN_K1, INPUT_PULLUP); pinMode(PIN_K2, INPUT_PULLUP);
  pinMode(PIN_K3, INPUT_PULLUP); pinMode(PIN_K4, INPUT_PULLUP);
  pinMode(PIN_MOTOR, OUTPUT);
  Wire.begin(PIN_SDA, PIN_SCL);
  delay(200);
  u8g2.setI2CAddress(0x3C * 2); u8g2.begin(); u8g2.setContrast(255);
  rtc.begin();
  LittleFS.begin(true);
  loadAccounts();
  USB.productName("SKey Pro Keyboard");
  USB.manufacturerName("SKey");
  USB.begin(); Keyboard.begin();
  pixel.begin();
  pixel.setPixelColor(0, 0x00FF00); pixel.show(); delay(300); pixel.setPixelColor(0, 0); pixel.show();
}

void loop() {
  ButtonEvt e = getButton();
  
  // 短按 K4: 切換設定模式
  if (e.pin == PIN_K4 && e.type == SHORT) {
    if (currentMode == MODE_CONFIG) {
      currentMode = MODE_BROWSE; dnsServer.stop(); WiFi.softAPdisconnect(true);
    } else { currentMode = MODE_CONFIG; setupWebServer(); }
    feedback(100, 0x00FF00);
  }
  // 長按 K4: AC+PW (E-E Mode)
  else if (e.pin == PIN_K4 && e.type == LONG && currentMode == MODE_BROWSE) {
    activeFillMode = MODE_AC_PW_ENTER;
    currentMode = MODE_PIN_VERIFY;
    pinIdx = 0; memset(pinInput, 0, sizeof(pinInput));
    feedback(100, 0xFFFF00);
  }

  switch (currentMode) {
    case MODE_BROWSE:
      if (e.type != NONE) {
        if (e.pin == PIN_K1) { currentAccIdx = (currentAccIdx - 1 + (int)accounts.size()) % (int)accounts.size(); feedback(30, 0); }
        else if (e.pin == PIN_K2) { currentAccIdx = (currentAccIdx + 1) % (int)accounts.size(); feedback(30, 0); }
        else if (e.pin == PIN_K3) { 
          currentMode = MODE_PIN_VERIFY; pinIdx = 0; 
          activeFillMode = (e.type == LONG) ? MODE_AC_PW_TAB : MODE_PW_ONLY;
          memset(pinInput, 0, sizeof(pinInput)); 
          feedback(100, 0x0000FF); 
        }
      }
      break;

    case MODE_PIN_VERIFY:
      if (e.type != NONE && e.pin != PIN_K4) {
        pinInput[pinIdx++] = (e.type == SHORT) ? 1 : 2;
        if (pinIdx == 4) {
          bool ok = true;
          for (int i=0; i<4; i++) if (pinInput[i] != MASTER_PIN_SEQ[i]) ok = false;
          if (ok) {
            feedback(200, 0x00FF00);
            Account &acc = accounts[currentAccIdx];
            
            // --- USB HID 核心輸出邏輯 ---
            if (activeFillMode == MODE_AC_PW_TAB) {
              // T-E Mode: Account -> Tab -> PW -> Enter
              Keyboard.print(decrypt(acc.un, deviceMasterKey)); delay(100);
              Keyboard.write(KEY_TAB); delay(1000);
              Keyboard.print(decrypt(acc.pw, deviceMasterKey)); delay(100);
              Keyboard.write(KEY_RETURN);
            } 
            else if (activeFillMode == MODE_AC_PW_ENTER) {
              // E-E Mode: Account -> Enter -> PW -> Enter
              Keyboard.print(decrypt(acc.un, deviceMasterKey)); delay(100);
              Keyboard.write(KEY_RETURN); delay(5000); // Enter 換行通常需要較多反應時間
              Keyboard.print(decrypt(acc.pw, deviceMasterKey)); delay(100);
              Keyboard.write(KEY_RETURN);
            } 
            else {
              // PW Only
              Keyboard.print(decrypt(acc.pw, deviceMasterKey)); delay(100);
              Keyboard.write(KEY_RETURN);
            }
            // ---------------------------
            
          } else { feedback(500, 0xFF0000); }
          currentMode = MODE_BROWSE;
        }
      }
      break;

    case MODE_CONFIG:
      dnsServer.processNextRequest(); server.handleClient();
      break;
  }

  u8g2.clearBuffer();
  if (currentMode == MODE_BROWSE) drawBrowse();
  else if (currentMode == MODE_PIN_VERIFY) drawPinInput();
  else if (currentMode == MODE_CONFIG) drawQROptimized();
  u8g2.sendBuffer();
}