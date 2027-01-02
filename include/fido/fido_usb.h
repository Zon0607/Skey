// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_FIDO_USB_H
#define SKEY_FIDO_USB_H

#include <stddef.h>
#include <stdint.h>

// 在 USB.begin() 之前呼叫，註冊獨立無 Report ID 的 CTAPHID (0xF1D0) 介面
bool skeyFidoUsbInit();

// 從 TinyUSB RX Queue 取出 64-byte CTAPHID 封包（阻塞最多 waitMs 毫秒）
bool skeyFidoUsbReceivePacket(uint8_t outPkt[64], uint32_t waitMs);

// 執行緒安全送出 64-byte CTAPHID 封包（經 usbd_defer_func 交由 usbd 任務發送）
bool skeyFidoUsbSendPacket(const uint8_t pkt[64], uint32_t timeoutMs);

// 目前 FIDO2 介面是否已完成主機 USB 列舉
bool skeyFidoUsbIsMounted();

// 取得除錯統計資訊與實際分配到的介面／端點編號
void skeyFidoUsbGetStats(uint32_t& rxCount, uint32_t& txCount,
                         uint8_t& itfNum, uint8_t& epIn, uint8_t& epOut);

#endif // SKEY_FIDO_USB_H
