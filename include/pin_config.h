// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef PIN_CONFIG_H
#define PIN_CONFIG_H

// I2C 介面 (OLED & RTC)
#define PIN_SDA 9
#define PIN_SCL 10

// 按鍵定義
#define PIN_K1 15  // 上選 / 數值+
#define PIN_K2 16  // 下選 / 數值-
#define PIN_K3 17  // 確認
#define PIN_K4 18  // 模式切換 / 返回

// 周邊設備
#define PIN_MOTOR 13  // 早期 v1.0 接線為 GPIO 4；v2.0.4+ 統一改為 GPIO 13
#define PIN_RGB_LED 48

#endif