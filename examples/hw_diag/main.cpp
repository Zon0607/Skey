// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Zon0607

/*
 * 專案：SKey Pro 硬體診斷工具 v2.2 (獨立 bring-up 測試範例)
 * -------------------------------------------------------
 * [用途]
 * 新板子焊接完成後可暫時替換 src/main.cpp 燒錄驗證：
 * - I2C 掃描（OLED 0x3C/0x3D、DS3231 RTC 0x68/0x57）
 * - OLED 顯示與 RTC 即時走時
 * - K1–K4 四鍵視覺化反白、RGB LED 四色指示與震動馬達
 *
 * [修正日誌]
 * 1. 修正 OLED 建構子：移除重複引腳定義，改用預設 Wire 物件以避免衝突。
 * 2. 增加對比度補強：呼叫 setContrast(255) 確保螢幕亮度。
 * 3. 診斷確認：Serial 輸出已發現 0x3C，代表接線正常。
 * -------------------------------------------------------
 */

#include <Wire.h>
#include <U8g2lib.h>
#include <RTClib.h>
#include <Adafruit_NeoPixel.h>

// 引腳定義
#define PIN_SDA 9
#define PIN_SCL 10
#define PIN_K1 15
#define PIN_K2 16
#define PIN_K3 17
#define PIN_K4 18
#define PIN_MOTOR 4
#define PIN_RGB_LED 48

// 物件初始化 - 修正：不再建構子中重複指定引腳，讓其使用已經 begin 的 Wire
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, /* reset= */ U8X8_PIN_NONE);
RTC_DS3231 rtc;
Adafruit_NeoPixel pixel(1, PIN_RGB_LED, NEO_GRB + NEO_KHZ800);

// 全域變數
bool rtcFound = false;
bool oledFound = false;
char timeStr[10];
char dateStr[20];

void scanI2C() {
  Serial.println("\n[I2C Scanner] 診斷中...");
  byte error, address;
  int nDevices = 0;

  for (address = 1; address < 127; address++) {
    Wire.beginTransmission(address);
    error = Wire.endTransmission();

    if (error == 0) {
      Serial.print(">>> 發現設備於 0x");
      Serial.println(address, HEX);
      if (address == 0x3C || address == 0x3D) oledFound = true;
      if (address == 0x68 || address == 0x57) rtcFound = true;
      nDevices++;
    }
  }
}

void setup() {
  Serial.begin(115200);
  
  // 初始化 RGB LED
  pixel.begin();
  pixel.setBrightness(50);
  pixel.setPixelColor(0, pixel.Color(255, 100, 0)); 
  pixel.show();

  // 初始化馬達與按鍵
  pinMode(PIN_MOTOR, OUTPUT);
  digitalWrite(PIN_MOTOR, LOW);
  pinMode(PIN_K1, INPUT_PULLUP);
  pinMode(PIN_K2, INPUT_PULLUP);
  pinMode(PIN_K3, INPUT_PULLUP);
  pinMode(PIN_K4, INPUT_PULLUP);

  // 重要：先初始化 Wire，並指定引腳
  Wire.begin(PIN_SDA, PIN_SCL);
  Wire.setClock(100000); 
  delay(500);
  
  scanI2C();

  if (rtcFound) {
    if (rtc.begin()) {
      Serial.println("[OK] RTC 已啟動");
    } else {
      rtcFound = false;
    }
  }
  
  if (oledFound) {
    if (u8g2.begin()) {
      Serial.println("[OK] OLED 初始化成功");
      u8g2.setContrast(255); // 確保對比度最高
      u8g2.enableUTF8Print();
    } else {
      Serial.println("[ERR] OLED 初始化失敗");
      oledFound = false;
    }
  }

  // 啟動完成
  pixel.setPixelColor(0, pixel.Color(0, 255, 0));
  pixel.show();
  delay(300);
  pixel.setPixelColor(0, pixel.Color(0, 0, 0));
  pixel.show();
}

void loop() {
  // 1. 讀取按鍵狀態
  bool btnState[4];
  btnState[0] = (digitalRead(PIN_K1) == LOW);
  btnState[1] = (digitalRead(PIN_K2) == LOW);
  btnState[2] = (digitalRead(PIN_K3) == LOW);
  btnState[3] = (digitalRead(PIN_K4) == LOW);

  bool anyPressed = btnState[0] || btnState[1] || btnState[2] || btnState[3];

  // 2. 處理互動回饋
  if (anyPressed) {
    digitalWrite(PIN_MOTOR, HIGH);
    if (btnState[0]) pixel.setPixelColor(0, pixel.Color(255, 0, 0));
    else if (btnState[1]) pixel.setPixelColor(0, pixel.Color(0, 255, 0));
    else if (btnState[2]) pixel.setPixelColor(0, pixel.Color(0, 0, 255));
    else if (btnState[3]) pixel.setPixelColor(0, pixel.Color(255, 255, 0));
    pixel.show();
  } else {
    digitalWrite(PIN_MOTOR, LOW);
    pixel.setPixelColor(0, pixel.Color(0, 0, 0));
    pixel.show();
  }

  // 3. 更新 OLED 顯示
  if (oledFound) {
    u8g2.clearBuffer();
    
    u8g2.setFont(u8g2_font_unifont_t_chinese1);
    u8g2.drawUTF8(0, 14, "SKey Pro 診斷中心");
    u8g2.drawLine(0, 16, 128, 16);

    // RTC 時間
    if (rtcFound) {
      DateTime now = rtc.now();
      if (now.year() < 2000) {
        u8g2.setFont(u8g2_font_6x10_tf);
        u8g2.drawStr(0, 40, "RTC Battery Low?");
      } else {
        sprintf(dateStr, "%04d/%02d/%02d", now.year(), now.month(), now.day());
        sprintf(timeStr, "%02d:%02d:%02d", now.hour(), now.minute(), now.second());
        u8g2.setFont(u8g2_font_6x10_tf);
        u8g2.setCursor(0, 28);
        u8g2.print(dateStr);
        u8g2.setFont(u8g2_font_t0_22_tr);
        u8g2.setCursor(25, 48);
        u8g2.print(timeStr);
      }
    } else {
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.drawStr(0, 40, "RTC: NO DATA");
    }

    // 按鍵視覺化
    u8g2.drawLine(0, 51, 128, 51);
    for (int i = 0; i < 4; i++) {
      int x = i * 32;
      u8g2.drawFrame(x + 2, 54, 28, 10);
      u8g2.setFont(u8g2_font_5x7_tf);
      u8g2.setCursor(x + 8, 62);
      u8g2.print("K"); u8g2.print(i + 1);
      
      if (btnState[i]) {
        u8g2.drawBox(x + 2, 54, 28, 10);
        u8g2.setDrawColor(0);
        u8g2.setCursor(x + 8, 62);
        u8g2.print("K"); u8g2.print(i + 1);
        u8g2.setDrawColor(1);
      }
    }
    u8g2.sendBuffer();
  }

  delay(20);
}
