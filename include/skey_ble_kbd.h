// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_BLE_KBD_H
#define SKEY_BLE_KBD_H

#include <stdint.h>

struct BlePairPromptSnapshot {
  bool     active     = false;
  bool     needConfirm = true; // true = Numeric Comparison (K3/K4), false = display-only Passkey Entry
  uint32_t seq        = 0;
  uint32_t passkey    = 0;
  uint32_t deadlineMs = 0;
};

using BlePairAllowFn = bool (*)();

void skeyBleKbdSetPairAllowCallback(BlePairAllowFn fn);

bool skeyBleKbdStart();
void skeyBleKbdStop();
bool skeyBleKbdIsRunning();

// 僅在連線完成且通過加密驗證（encrypted + authenticated）後回傳 true
bool skeyBleKbdIsConnected();
bool skeyBleKbdIsPeerConnected();

uint8_t skeyBleKbdGetHostLeds();

// 若 NimBLE 尚未初始化，回傳快取或 -1；清除綁定時會視需要短暫初始化 NimBLE
int  skeyBleKbdBondCount();
bool skeyBleKbdClearBonds();

bool skeyBleKbdSendReport(uint8_t modifiers, uint8_t keycode);

void skeyBleKbdSnapshotPairPrompt(BlePairPromptSnapshot& out);
bool skeyBleKbdSubmitPairDecision(uint32_t expectedSeq, bool approve);
void skeyBleKbdCancelPairPrompt();

#endif // SKEY_BLE_KBD_H
