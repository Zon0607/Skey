// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_WEBUSB_H
#define SKEY_WEBUSB_H

#include <stddef.h>
#include <stdint.h>

// 在 USB.begin() 之前呼叫，註冊 WebUSB Vendor 介面（修正 WinUSB bFirstInterface）
bool skeyWebUsbInit(uint8_t expectedItfNum, bool enableLandingPage = true);

// 動態切換是否回應 WebUSB Landing Page 請求（STALL 即抑制瀏覽器通知，不影響連線）
void skeyWebUsbSetLandingEnabled(bool enabled);

// 目前 WebUSB Vendor 介面是否已完成主機 USB 列舉
bool skeyWebUsbIsMounted();

// 非阻塞讀取一行 NDJSON（遇到 '\n' 回傳 true 並填入 null-terminated 字串）
bool skeyWebUsbPollLine(char* outBuf, size_t maxLen);

// 以 <=64B 分塊寫出 NDJSON 回應（結尾自動補 '\n'，附逾時保護避免卡死 loop）
bool skeyWebUsbSendLine(const char* jsonStr, size_t len);

// 清除未完成的 RX 緩衝與殘留位元組（USB 重置／拔線時呼叫）
void skeyWebUsbResetRx();

#endif // SKEY_WEBUSB_H
