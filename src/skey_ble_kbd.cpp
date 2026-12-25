// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Zon0607

#include "skey_ble_kbd.h"
#include "skey_core.h"

#include <Arduino.h>
#include <NimBLEDevice.h>
#include <NimBLEHIDDevice.h>
#include <esp_random.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <string.h>

// 標準 Boot-compatible HID 鍵盤 Report Descriptor（Report ID = 1，8-byte Input + 1-byte LED Output）
static const uint8_t kBleKeyboardReportMap[] = {
  0x05, 0x01,       // Usage Page (Generic Desktop)
  0x09, 0x06,       // Usage (Keyboard)
  0xA1, 0x01,       // Collection (Application)
  0x85, 0x01,       //   Report ID (1)
  0x05, 0x07,       //   Usage Page (Key Codes)
  0x19, 0xE0,       //   Usage Minimum (Left Control)
  0x29, 0xE7,       //   Usage Maximum (Right GUI)
  0x15, 0x00,       //   Logical Minimum (0)
  0x25, 0x01,       //   Logical Maximum (1)
  0x75, 0x01,       //   Report Size (1)
  0x95, 0x08,       //   Report Count (8)
  0x81, 0x02,       //   Input (Data, Variable, Absolute) - Modifier byte
  0x95, 0x01,       //   Report Count (1)
  0x75, 0x08,       //   Report Size (8)
  0x81, 0x01,       //   Input (Constant) - Reserved byte
  0x95, 0x05,       //   Report Count (5)
  0x75, 0x01,       //   Report Size (1)
  0x05, 0x08,       //   Usage Page (LEDs)
  0x19, 0x01,       //   Usage Minimum (Num Lock)
  0x29, 0x05,       //   Usage Maximum (Kana)
  0x91, 0x02,       //   Output (Data, Variable, Absolute) - LED report
  0x95, 0x01,       //   Report Count (1)
  0x75, 0x03,       //   Report Size (3)
  0x91, 0x01,       //   Output (Constant) - LED padding
  0x95, 0x06,       //   Report Count (6)
  0x75, 0x08,       //   Report Size (8)
  0x15, 0x00,       //   Logical Minimum (0)
  0x25, 0x65,       //   Logical Maximum (101)
  0x05, 0x07,       //   Usage Page (Key Codes)
  0x19, 0x00,       //   Usage Minimum (0)
  0x29, 0x65,       //   Usage Maximum (101)
  0x81, 0x00,       //   Input (Data, Array) - Key arrays (6 bytes)
  0xC0              // End Collection
};

static constexpr uint32_t BLE_PAIR_TIMEOUT_MS = 25000UL;
static constexpr uint8_t  BLE_KBD_REPORT_ID   = 1;

static portMUX_TYPE          g_bleMux          = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t     g_pairSem         = nullptr;
static NimBLEServer*         g_bleServer       = nullptr;
static NimBLEHIDDevice*      g_bleHid          = nullptr;
static NimBLECharacteristic* g_inputReport     = nullptr;
static NimBLECharacteristic* g_outputReport    = nullptr;

static volatile bool         g_bleRunning      = false;
static volatile bool         g_peerConnected   = false;
static volatile bool         g_linkEncrypted   = false;
static volatile uint16_t     g_connHandle      = BLE_HS_CONN_HANDLE_NONE;
static volatile uint8_t      g_bleHostLeds     = 0;
static volatile int          g_cachedBondCount = -1;
static BlePairAllowFn        g_pairAllowFn     = nullptr;

struct BlePairState {
  bool     active      = false;
  bool     needConfirm = true;
  uint32_t seq         = 0;
  uint32_t passkey     = 0;
  uint32_t deadlineMs  = 0;
  int8_t   decision    = -1; // -1 pending, 0 deny, 1 approve
};
static BlePairState g_pairState;

static void clearPairStateLocked() {
  g_pairState.active = false;
  g_pairState.needConfirm = true;
  g_pairState.passkey = 0;
  g_pairState.deadlineMs = 0;
  g_pairState.decision = -1;
}

static uint32_t bleRandomU32() {
  return esp_random();
}

static inline bool isBleLinkTrusted(const ble_gap_conn_desc* desc) {
  return desc &&
         desc->sec_state.encrypted &&
         desc->sec_state.authenticated &&
         desc->sec_state.key_size == 16;
}

class SkeyBleLedCallbacks : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* pCharacteristic) override {
    if (!g_linkEncrypted) return;
    std::string val = pCharacteristic->getValue();
    if (!val.empty()) {
      g_bleHostLeds = static_cast<uint8_t>(val[0]);
    }
  }
};

static SkeyBleLedCallbacks g_ledCallbacks;

class SkeyBleServerCallbacks : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    (void)pServer;
    g_connHandle = desc->conn_handle;
    g_peerConnected = true;
    // 已綁定裝置由 Central 主動送 LL_ENC_REQ 恢復加密；嚴格要求 MITM 認證與 128-bit 金鑰
    g_linkEncrypted = isBleLinkTrusted(desc);
    g_bleHostLeds = 0;
  }

  void onDisconnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    (void)pServer;
    (void)desc;
    g_connHandle = BLE_HS_CONN_HANDLE_NONE;
    g_peerConnected = false;
    g_linkEncrypted = false;
    g_bleHostLeds = 0;
    skeyBleKbdCancelPairPrompt();
    // NimBLEServer::m_advertiseOnDisconnect 預設為 true，返回後會自動重啟廣播
  }

  void onAuthenticationComplete(ble_gap_conn_desc* desc) override {
    portENTER_CRITICAL(&g_bleMux);
    if (g_pairState.active && !g_pairState.needConfirm) {
      clearPairStateLocked();
    }
    portEXIT_CRITICAL(&g_bleMux);

    if (isBleLinkTrusted(desc)) {
      g_linkEncrypted = true;
      g_cachedBondCount = NimBLEDevice::getNumBonds();
    } else {
      g_linkEncrypted = false;
      // 拒絕未通過 MITM / 128-bit LE SC 驗證的連線並清除其綁定（防 Just Works 劫持）
      if (desc && desc->sec_state.bonded) {
        NimBLEDevice::deleteBond(NimBLEAddress(desc->peer_id_addr));
        g_cachedBondCount = NimBLEDevice::getNumBonds();
      }
      if (g_bleServer && desc && desc->conn_handle != BLE_HS_CONN_HANDLE_NONE) {
        g_bleServer->disconnect(desc->conn_handle);
      }
    }
  }

  uint32_t onPassKeyRequest() override {
    uint32_t pin = skey::randomIndex(1000000U, bleRandomU32);
    if (!g_bleRunning || (g_pairAllowFn && !g_pairAllowFn())) {
      uint16_t connH = g_connHandle;
      if (g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
        g_bleServer->disconnect(connH);
      }
      return pin; // 絕不回傳 0，避免未提示即以 000000 完成配對
    }
    uint32_t nowMs = static_cast<uint32_t>(millis());
    portENTER_CRITICAL(&g_bleMux);
    if (!g_bleRunning) {
      portEXIT_CRITICAL(&g_bleMux);
      return pin;
    }
    uint32_t seq = ++g_pairState.seq;
    if (seq == 0) g_pairState.seq = 1;
    g_pairState.active = true;
    g_pairState.needConfirm = false;
    g_pairState.passkey = pin;
    g_pairState.deadlineMs = nowMs + BLE_PAIR_TIMEOUT_MS;
    g_pairState.decision = -1;
    portEXIT_CRITICAL(&g_bleMux);
    return pin;
  }

  bool onConfirmPIN(uint32_t pin) override {
    if (!g_pairSem) return false;
    if (g_pairAllowFn && !g_pairAllowFn()) return false;

    // 清空殘留訊號量
    while (xSemaphoreTake(g_pairSem, 0) == pdTRUE) {}

    uint32_t nowMs = static_cast<uint32_t>(millis());
    uint32_t mySeq = 0;
    portENTER_CRITICAL(&g_bleMux);
    if (!g_bleRunning) {
      portEXIT_CRITICAL(&g_bleMux);
      return false;
    }
    mySeq = ++g_pairState.seq;
    if (mySeq == 0) mySeq = ++g_pairState.seq;
    g_pairState.active = true;
    g_pairState.needConfirm = true;
    g_pairState.passkey = pin;
    g_pairState.deadlineMs = nowMs + BLE_PAIR_TIMEOUT_MS;
    g_pairState.decision = -1;
    portEXIT_CRITICAL(&g_bleMux);

    bool approved = false;
    if (xSemaphoreTake(g_pairSem, pdMS_TO_TICKS(BLE_PAIR_TIMEOUT_MS)) == pdTRUE) {
      portENTER_CRITICAL(&g_bleMux);
      if (g_pairState.seq == mySeq && g_pairState.decision == 1) {
        approved = true;
      }
      clearPairStateLocked();
      portEXIT_CRITICAL(&g_bleMux);
    } else {
      portENTER_CRITICAL(&g_bleMux);
      if (g_pairState.seq == mySeq) {
        clearPairStateLocked();
      }
      portEXIT_CRITICAL(&g_bleMux);
    }
    return approved && g_bleRunning;
  }
};

static SkeyBleServerCallbacks g_serverCallbacks;

void skeyBleKbdSetPairAllowCallback(BlePairAllowFn fn) {
  g_pairAllowFn = fn;
}

bool skeyBleKbdStart() {
  if (g_bleRunning) return true;
  if (!g_pairSem) {
    g_pairSem = xSemaphoreCreateBinary();
    if (!g_pairSem) return false;
  }

  NimBLEDevice::init("SKey Pro");
  NimBLEDevice::setPower(ESP_PWR_LVL_P3);
  NimBLEDevice::setSecurityAuth(true, true, true); // bonding, MITM, Secure Connections
  NimBLEDevice::setSecurityIOCap(BLE_HS_IO_DISPLAY_YESNO);
  NimBLEDevice::setSecurityInitKey(BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID);
  NimBLEDevice::setSecurityRespKey(BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID);

  g_bleServer = NimBLEDevice::createServer();
  if (!g_bleServer) {
    NimBLEDevice::deinit(true);
    return false;
  }
  g_bleServer->setCallbacks(&g_serverCallbacks, false);

  g_bleHid = new NimBLEHIDDevice(g_bleServer);
  g_bleHid->manufacturer()->setValue("SKey");
  g_bleHid->pnp(0x02, 0x303A, 0x40B1, 0x0310);
  g_bleHid->hidInfo(0x00, 0x03); // RemoteWake (bit0) | NormallyConnectable (bit1)
  g_bleHid->reportMap(const_cast<uint8_t*>(kBleKeyboardReportMap),
                      static_cast<uint16_t>(sizeof(kBleKeyboardReportMap)));

  g_inputReport = g_bleHid->inputReport(BLE_KBD_REPORT_ID);
  g_outputReport = g_bleHid->outputReport(BLE_KBD_REPORT_ID);
  if (g_outputReport) {
    g_outputReport->setCallbacks(&g_ledCallbacks);
  }
  g_bleHid->setBatteryLevel(100);
  g_bleHid->startServices();

  NimBLEAdvertising* pAdv = NimBLEDevice::getAdvertising();
  pAdv->setAppearance(HID_KEYBOARD);
  pAdv->addServiceUUID(g_bleHid->hidService()->getUUID());
  pAdv->setScanResponse(true);
  pAdv->setMinPreferred(0x06);
  pAdv->setMaxPreferred(0x12);
  pAdv->start();

  g_peerConnected = false;
  g_linkEncrypted = false;
  g_bleHostLeds = 0;
  g_connHandle = BLE_HS_CONN_HANDLE_NONE;
  g_cachedBondCount = NimBLEDevice::getNumBonds();
  g_bleRunning = true;
  return true;
}

void skeyBleKbdStop() {
  portENTER_CRITICAL(&g_bleMux);
  bool wasRunning = g_bleRunning;
  g_bleRunning = false;
  portEXIT_CRITICAL(&g_bleMux);
  skeyBleKbdCancelPairPrompt();
  if (!wasRunning) return;
  g_peerConnected = false;
  g_linkEncrypted = false;
  g_bleHostLeds = 0;

  if (g_bleServer && g_connHandle != BLE_HS_CONN_HANDLE_NONE) {
    g_bleServer->disconnect(g_connHandle);
    delay(30);
  }
  NimBLEDevice::stopAdvertising();
  g_cachedBondCount = NimBLEDevice::getNumBonds();
  // clearAll=true 釋放 NimBLE/BT 佔用 RAM，確保 Wi-Fi AP 可正常啟動
  NimBLEDevice::deinit(true);
  delete g_bleHid;
  g_bleServer = nullptr;
  g_bleHid = nullptr;
  g_inputReport = nullptr;
  g_outputReport = nullptr;
  g_connHandle = BLE_HS_CONN_HANDLE_NONE;
}

bool skeyBleKbdIsRunning() {
  return g_bleRunning;
}

bool skeyBleKbdIsConnected() {
  return g_bleRunning && g_peerConnected && g_linkEncrypted;
}

bool skeyBleKbdIsPeerConnected() {
  return g_bleRunning && g_peerConnected;
}

uint8_t skeyBleKbdGetHostLeds() {
  return g_bleHostLeds;
}

int skeyBleKbdBondCount() {
  if (g_bleRunning) {
    g_cachedBondCount = NimBLEDevice::getNumBonds();
  }
  return g_cachedBondCount;
}

bool skeyBleKbdClearBonds() {
  skeyBleKbdCancelPairPrompt();
  if (g_bleRunning) {
    if (g_bleServer && g_connHandle != BLE_HS_CONN_HANDLE_NONE) {
      g_bleServer->disconnect(g_connHandle);
      delay(30);
    }
    NimBLEDevice::deleteAllBonds();
    g_cachedBondCount = 0;
    g_peerConnected = false;
    g_linkEncrypted = false;
    g_bleHostLeds = 0;
    NimBLEDevice::startAdvertising();
    return true;
  }

  // 若 BLE 未啟用，短暫初始化以刪除 NVS 綁定後立即釋放
  NimBLEDevice::init("SKey Pro");
  NimBLEDevice::deleteAllBonds();
  g_cachedBondCount = 0;
  NimBLEDevice::deinit(true);
  return true;
}

bool skeyBleKbdSendReport(uint8_t modifiers, uint8_t keycode) {
  if (!skeyBleKbdIsConnected() || !g_inputReport) return false;
  uint8_t report[8] = {modifiers, 0, keycode, 0, 0, 0, 0, 0};
  g_inputReport->setValue(report, sizeof(report));
  g_inputReport->notify();
  return true;
}

void skeyBleKbdSnapshotPairPrompt(BlePairPromptSnapshot& out) {
  portENTER_CRITICAL(&g_bleMux);
  out.active = g_pairState.active;
  out.needConfirm = g_pairState.needConfirm;
  out.seq = g_pairState.seq;
  out.passkey = g_pairState.passkey;
  out.deadlineMs = g_pairState.deadlineMs;
  portEXIT_CRITICAL(&g_bleMux);
}

bool skeyBleKbdSubmitPairDecision(uint32_t expectedSeq, bool approve) {
  bool ok = false;
  portENTER_CRITICAL(&g_bleMux);
  if (g_pairState.active && g_pairState.needConfirm && g_pairState.seq == expectedSeq) {
    g_pairState.decision = approve ? 1 : 0;
    g_pairState.active = false;
    ok = true;
  }
  portEXIT_CRITICAL(&g_bleMux);
  if (ok && g_pairSem) {
    xSemaphoreGive(g_pairSem);
  }
  return ok;
}

void skeyBleKbdCancelPairPrompt() {
  bool wake = false;
  bool disconnectPeer = false;
  uint16_t connH = BLE_HS_CONN_HANDLE_NONE;
  portENTER_CRITICAL(&g_bleMux);
  if (g_pairState.active) {
    g_pairState.decision = 0;
    g_pairState.active = false;
    wake = g_pairState.needConfirm;
    if (!g_pairState.needConfirm && !g_linkEncrypted) {
      disconnectPeer = true;
      connH = g_connHandle;
    }
  }
  portEXIT_CRITICAL(&g_bleMux);
  if (wake && g_pairSem) {
    xSemaphoreGive(g_pairSem);
  }
  if (disconnectPeer && g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
    g_bleServer->disconnect(connH);
  }
}
