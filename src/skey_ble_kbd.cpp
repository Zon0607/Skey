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
#include <new>
#include <nvs.h>
#include <stdio.h>
#include <string.h>

#if !defined(MYNEWT_VAL_BLE_SM_LEGACY) || (MYNEWT_VAL(BLE_SM_LEGACY) != 0)
#error "BLE Legacy Pairing must be disabled (MYNEWT_VAL_BLE_SM_LEGACY=0) for SC-only mode"
#endif
#if !defined(MYNEWT_VAL_BLE_SM_SC) || (MYNEWT_VAL(BLE_SM_SC) == 0)
#error "BLE Secure Connections (MYNEWT_VAL_BLE_SM_SC=1) must be enabled"
#endif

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

static constexpr uint32_t BLE_PAIR_TIMEOUT_MS       = 25000UL;
static constexpr uint32_t BLE_PAIR_DENY_COOLDOWN_MS = 15000UL;
static constexpr uint32_t BLE_TEARDOWN_WAIT_MS      = 500UL;
static constexpr uint8_t  BLE_KBD_REPORT_ID         = 1;
static constexpr char     BLE_NVS_NAMESPACE[]       = "nimble_bond";

#ifdef CONFIG_BT_NIMBLE_MAX_BONDS
static constexpr int BLE_MAX_BONDS_CFG = CONFIG_BT_NIMBLE_MAX_BONDS;
#else
static constexpr int BLE_MAX_BONDS_CFG = 4;
#endif

#ifdef CONFIG_BT_NIMBLE_MAX_CCCDS
static constexpr int BLE_MAX_CCCDS_CFG = CONFIG_BT_NIMBLE_MAX_CCCDS;
#else
static constexpr int BLE_MAX_CCCDS_CFG = 24;
#endif

static portMUX_TYPE          g_bleMux            = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t     g_pairSem           = nullptr;
static NimBLEServer*         g_bleServer         = nullptr;
static NimBLEHIDDevice*      g_bleHid            = nullptr;
static NimBLECharacteristic* g_inputReport       = nullptr;
static NimBLECharacteristic* g_outputReport      = nullptr;

static volatile bool         g_bleRunning        = false;
static volatile bool         g_stopping          = false;
static volatile int          g_activeCallbacks   = 0;
static volatile bool         g_peerConnected     = false;
static volatile bool         g_linkEncrypted     = false;
static volatile uint16_t     g_connHandle        = BLE_HS_CONN_HANDLE_NONE;
static volatile uint8_t      g_bleHostLeds       = 0;
static volatile int          g_cachedBondCount   = -1;
static uint32_t              g_pairWindowUntilMs = 0;
static uint32_t              g_pairDenyUntilMs   = 0;
static BlePairAllowFn        g_pairAllowFn       = nullptr;

struct BlePairState {
  bool     active      = false;
  bool     needConfirm = true;
  uint32_t seq         = 0;
  uint32_t passkey     = 0;
  uint32_t deadlineMs  = 0;
  int8_t   decision    = -1; // -1 pending, 0 deny, 1 approve
};
static BlePairState g_pairState;

struct ScopedBleCbGuard {
  ScopedBleCbGuard() {
    portENTER_CRITICAL(&g_bleMux);
    ++g_activeCallbacks;
    portEXIT_CRITICAL(&g_bleMux);
  }
  ~ScopedBleCbGuard() {
    portENTER_CRITICAL(&g_bleMux);
    if (g_activeCallbacks > 0) --g_activeCallbacks;
    portEXIT_CRITICAL(&g_bleMux);
  }
};

static inline uint32_t nonZeroBleMs(uint32_t v) {
  return (v == 0) ? 1U : v;
}

static void clearPairStateLocked() {
  g_pairState.active = false;
  g_pairState.needConfirm = true;
  g_pairState.passkey = 0;
  g_pairState.deadlineMs = 0;
  g_pairState.decision = -1;
}

static bool isPairWindowOpenLocked(uint32_t nowMs) {
  return (g_pairWindowUntilMs != 0) && skey::isTimeActive(g_pairWindowUntilMs, nowMs);
}

static bool isDenyCooldownLocked(uint32_t nowMs) {
  return (g_pairDenyUntilMs != 0) && skey::isTimeActive(g_pairDenyUntilMs, nowMs);
}

static void setDenyCooldownLocked(uint32_t nowMs) {
  g_pairWindowUntilMs = 0;
  g_pairDenyUntilMs = nonZeroBleMs(nowMs + BLE_PAIR_DENY_COOLDOWN_MS);
}

static bool canAcceptNewPairing(uint32_t nowMs) {
  bool allowTime = false;
  portENTER_CRITICAL(&g_bleMux);
  allowTime = g_bleRunning && !g_stopping &&
              isPairWindowOpenLocked(nowMs) && !isDenyCooldownLocked(nowMs);
  portEXIT_CRITICAL(&g_bleMux);
  if (!allowTime) return false;
  if (g_pairAllowFn && !g_pairAllowFn()) return false;
  return NimBLEDevice::getNumBonds() < BLE_MAX_BONDS_CFG;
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

static void waitForBleCallbacksAndDisconnect() {
  uint32_t startMs = static_cast<uint32_t>(millis());
  while (static_cast<uint32_t>(millis() - startMs) < BLE_TEARDOWN_WAIT_MS) {
    int cbs = 0;
    portENTER_CRITICAL(&g_bleMux);
    cbs = g_activeCallbacks;
    portEXIT_CRITICAL(&g_bleMux);
    if (cbs == 0 && !g_peerConnected) break;
    delay(5);
  }
}

static bool nvsHasBlobPrefix(nvs_handle_t h, const char* prefix, int maxIdx) {
  char key[16];
  for (int i = 1; i <= maxIdx; ++i) {
    snprintf(key, sizeof(key), "%s_%d", prefix, i);
    size_t sz = 0;
    esp_err_t err = nvs_get_blob(h, key, nullptr, &sz);
    if (err != ESP_ERR_NVS_NOT_FOUND) {
      return true; // ESP_OK or read error -> fail-closed
    }
  }
  return false;
}

bool skeyBleKbdHasNvsBonds() {
  nvs_handle_t h = 0;
  esp_err_t err = nvs_open(BLE_NVS_NAMESPACE, NVS_READONLY, &h);
  if (err == ESP_ERR_NVS_NOT_FOUND) return false;
  if (err != ESP_OK) return true; // fail-closed
  bool hasAny = nvsHasBlobPrefix(h, "our_sec", BLE_MAX_BONDS_CFG) ||
                nvsHasBlobPrefix(h, "peer_sec", BLE_MAX_BONDS_CFG) ||
                nvsHasBlobPrefix(h, "p_dev_rec", BLE_MAX_BONDS_CFG + 1) ||
                nvsHasBlobPrefix(h, "cccd_sec", BLE_MAX_CCCDS_CFG);
  nvs_close(h);
  return hasAny;
}

static int countNvsBondsLocked() {
  nvs_handle_t h = 0;
  esp_err_t err = nvs_open(BLE_NVS_NAMESPACE, NVS_READONLY, &h);
  if (err == ESP_ERR_NVS_NOT_FOUND) return 0;
  if (err != ESP_OK) return -1;
  int count = 0;
  char key[16];
  for (int i = 1; i <= BLE_MAX_BONDS_CFG; ++i) {
    size_t sz = 0;
    snprintf(key, sizeof(key), "our_sec_%d", i);
    esp_err_t eOur = nvs_get_blob(h, key, nullptr, &sz);
    snprintf(key, sizeof(key), "peer_sec_%d", i);
    esp_err_t ePeer = nvs_get_blob(h, key, nullptr, &sz);
    if (eOur == ESP_OK || ePeer == ESP_OK) {
      ++count;
    }
  }
  nvs_close(h);
  return count;
}

static bool eraseBleBondNvsNamespace() {
  nvs_handle_t h = 0;
  esp_err_t err = nvs_open(BLE_NVS_NAMESPACE, NVS_READWRITE, &h);
  if (err == ESP_ERR_NVS_NOT_FOUND) return true;
  if (err != ESP_OK) return false;
  esp_err_t e1 = nvs_erase_all(h);
  esp_err_t e2 = (e1 == ESP_OK) ? nvs_commit(h) : e1;
  nvs_close(h);
  return (e2 == ESP_OK);
}

static void cleanupFailedStart() {
  portENTER_CRITICAL(&g_bleMux);
  g_bleRunning = false;
  portEXIT_CRITICAL(&g_bleMux);
  NimBLEDevice::stopAdvertising();
  NimBLEDevice::deinit(true);
  delete g_bleHid;
  g_bleServer = nullptr;
  g_bleHid = nullptr;
  g_inputReport = nullptr;
  g_outputReport = nullptr;
  g_connHandle = BLE_HS_CONN_HANDLE_NONE;
  g_peerConnected = false;
  g_linkEncrypted = false;
  g_bleHostLeds = 0;
}

class SkeyBleLedCallbacks : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* pCharacteristic) override {
    ScopedBleCbGuard cbGuard;
    if (!g_bleRunning || g_stopping || !g_linkEncrypted || !pCharacteristic) return;
    std::string val = pCharacteristic->getValue();
    if (!val.empty()) {
      g_bleHostLeds = static_cast<uint8_t>(val[0]);
    }
  }
};

static SkeyBleLedCallbacks g_ledCallbacks;

class SkeyBleServerCallbacks : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    ScopedBleCbGuard cbGuard;
    if (!g_bleRunning || g_stopping || !pServer || !desc) return;
    // shortcut: host-side IRK bond filter instead of LL whitelist because NimBLE 1.4.3 whiteListAdd drops RPA-rotating iOS/Android/Win11 bonded peers; upgrade if NimBLE 2.x adds controller resolving list
    bool knownBond = NimBLEDevice::isBonded(NimBLEAddress(desc->peer_id_addr));
    if (!knownBond && !canAcceptNewPairing(static_cast<uint32_t>(millis()))) {
      pServer->disconnect(desc->conn_handle);
      return;
    }
    g_connHandle = desc->conn_handle;
    g_peerConnected = true;
    g_linkEncrypted = isBleLinkTrusted(desc);
    g_bleHostLeds = 0;
  }

  void onDisconnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    ScopedBleCbGuard cbGuard;
    (void)pServer;
    (void)desc;
    g_connHandle = BLE_HS_CONN_HANDLE_NONE;
    g_peerConnected = false;
    g_linkEncrypted = false;
    g_bleHostLeds = 0;
    skeyBleKbdCancelPairPrompt();
    if (g_bleRunning && !g_stopping &&
        (NimBLEDevice::getNumBonds() > 0 || skeyBleKbdIsPairWindowOpen())) {
      NimBLEDevice::startAdvertising();
    }
  }

  void onAuthenticationComplete(ble_gap_conn_desc* desc) override {
    ScopedBleCbGuard cbGuard;
    uint32_t nowMs = static_cast<uint32_t>(millis());
    portENTER_CRITICAL(&g_bleMux);
    if (g_pairState.active && !g_pairState.needConfirm) {
      clearPairStateLocked();
    }
    portEXIT_CRITICAL(&g_bleMux);

    if (g_bleRunning && !g_stopping && isBleLinkTrusted(desc)) {
      g_linkEncrypted = true;
      g_cachedBondCount = NimBLEDevice::getNumBonds();
      portENTER_CRITICAL(&g_bleMux);
      g_pairWindowUntilMs = 0;
      portEXIT_CRITICAL(&g_bleMux);
    } else {
      g_linkEncrypted = false;
      portENTER_CRITICAL(&g_bleMux);
      setDenyCooldownLocked(nowMs);
      portEXIT_CRITICAL(&g_bleMux);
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
    ScopedBleCbGuard cbGuard;
    uint32_t pin = 0;
    do {
      pin = skey::randomIndex(1000000U, bleRandomU32);
    } while (pin == 0);
    uint32_t nowMs = static_cast<uint32_t>(millis());
    if (!canAcceptNewPairing(nowMs)) {
      uint16_t connH = g_connHandle;
      if (g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
        g_bleServer->disconnect(connH);
      }
      return pin; // 絕不回傳 0，避免未提示即以 000000 完成配對
    }
    portENTER_CRITICAL(&g_bleMux);
    if (!g_bleRunning || g_stopping) {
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
    ScopedBleCbGuard cbGuard;
    uint32_t nowMs = static_cast<uint32_t>(millis());
    if (!g_pairSem || !canAcceptNewPairing(nowMs)) return false;

    while (xSemaphoreTake(g_pairSem, 0) == pdTRUE) {}

    uint32_t mySeq = 0;
    portENTER_CRITICAL(&g_bleMux);
    if (!g_bleRunning || g_stopping) {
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
    if (!approved) {
      portENTER_CRITICAL(&g_bleMux);
      setDenyCooldownLocked(static_cast<uint32_t>(millis()));
      portEXIT_CRITICAL(&g_bleMux);
    }
    return approved && g_bleRunning && !g_stopping;
  }
};

static SkeyBleServerCallbacks g_serverCallbacks;

void skeyBleKbdSetPairAllowCallback(BlePairAllowFn fn) {
  g_pairAllowFn = fn;
}

bool skeyBleKbdStart() {
  if (g_bleRunning) return true;
  if (g_stopping) return false;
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
  g_bleServer->advertiseOnDisconnect(false);

  g_bleHid = new (std::nothrow) NimBLEHIDDevice(g_bleServer);
  if (!g_bleHid) {
    NimBLEDevice::deinit(true);
    g_bleServer = nullptr;
    return false;
  }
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

  g_peerConnected = false;
  g_linkEncrypted = false;
  g_bleHostLeds = 0;
  g_connHandle = BLE_HS_CONN_HANDLE_NONE;
  g_cachedBondCount = NimBLEDevice::getNumBonds();

  portENTER_CRITICAL(&g_bleMux);
  g_stopping = false;
  g_bleRunning = true;
  portEXIT_CRITICAL(&g_bleMux);

  if (g_cachedBondCount > 0 || skeyBleKbdIsPairWindowOpen()) {
    if (!pAdv->start()) {
      cleanupFailedStart();
      return false;
    }
  }
  return true;
}

void skeyBleKbdStop() {
  portENTER_CRITICAL(&g_bleMux);
  bool wasRunning = g_bleRunning;
  g_stopping = true;
  g_bleRunning = false;
  g_pairWindowUntilMs = 0;
  portEXIT_CRITICAL(&g_bleMux);
  skeyBleKbdCancelPairPrompt();
  if (!wasRunning) {
    portENTER_CRITICAL(&g_bleMux);
    g_stopping = false;
    portEXIT_CRITICAL(&g_bleMux);
    return;
  }

  uint16_t connH = g_connHandle;
  if (g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
    g_bleServer->disconnect(connH);
  }
  waitForBleCallbacksAndDisconnect();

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
  g_peerConnected = false;
  g_linkEncrypted = false;
  g_bleHostLeds = 0;
  portENTER_CRITICAL(&g_bleMux);
  g_stopping = false;
  portEXIT_CRITICAL(&g_bleMux);
}

bool skeyBleKbdIsRunning() {
  return g_bleRunning;
}

bool skeyBleKbdOpenPairWindow(uint32_t durationMs) {
  if (!g_bleRunning || g_stopping || durationMs == 0) return false;
  if (NimBLEDevice::getNumBonds() >= BLE_MAX_BONDS_CFG) return false;
  uint32_t nowMs = static_cast<uint32_t>(millis());
  portENTER_CRITICAL(&g_bleMux);
  g_pairWindowUntilMs = nonZeroBleMs(nowMs + durationMs);
  g_pairDenyUntilMs = 0;
  portEXIT_CRITICAL(&g_bleMux);
  if (!g_peerConnected) {
    if (!NimBLEDevice::startAdvertising()) {
      portENTER_CRITICAL(&g_bleMux);
      g_pairWindowUntilMs = 0;
      portEXIT_CRITICAL(&g_bleMux);
      return false;
    }
  }
  return true;
}

void skeyBleKbdClosePairWindow() {
  portENTER_CRITICAL(&g_bleMux);
  g_pairWindowUntilMs = 0;
  portEXIT_CRITICAL(&g_bleMux);
  if (g_bleRunning && !g_stopping && !g_peerConnected && NimBLEDevice::getNumBonds() == 0) {
    NimBLEDevice::stopAdvertising();
  }
}

bool skeyBleKbdIsPairWindowOpen() {
  uint32_t nowMs = static_cast<uint32_t>(millis());
  portENTER_CRITICAL(&g_bleMux);
  bool open = isPairWindowOpenLocked(nowMs);
  portEXIT_CRITICAL(&g_bleMux);
  return open;
}

uint32_t skeyBleKbdPairWindowRemainingSec() {
  uint32_t nowMs = static_cast<uint32_t>(millis());
  portENTER_CRITICAL(&g_bleMux);
  uint32_t until = g_pairWindowUntilMs;
  portEXIT_CRITICAL(&g_bleMux);
  if (until == 0 || !skey::isTimeActive(until, nowMs)) return 0;
  uint32_t remMs = until - nowMs;
  return (remMs + 999UL) / 1000UL;
}

void skeyBleKbdTick() {
  if (!g_bleRunning || g_stopping) return;
  uint32_t nowMs = static_cast<uint32_t>(millis());
  bool expired = false;
  portENTER_CRITICAL(&g_bleMux);
  if (g_pairWindowUntilMs != 0 && !skey::isTimeActive(g_pairWindowUntilMs, nowMs)) {
    expired = true;
  }
  portEXIT_CRITICAL(&g_bleMux);
  if (expired) {
    skeyBleKbdClosePairWindow();
  }
}

bool skeyBleKbdIsConnected() {
  return g_bleRunning && !g_stopping && g_peerConnected && g_linkEncrypted;
}

bool skeyBleKbdIsPeerConnected() {
  return g_bleRunning && !g_stopping && g_peerConnected;
}

uint8_t skeyBleKbdGetHostLeds() {
  return g_bleHostLeds;
}

int skeyBleKbdBondCount() {
  if (g_bleRunning && !g_stopping) {
    g_cachedBondCount = NimBLEDevice::getNumBonds();
  } else {
    g_cachedBondCount = countNvsBondsLocked();
  }
  return g_cachedBondCount;
}

bool skeyBleKbdClearBonds() {
  skeyBleKbdClosePairWindow();
  skeyBleKbdCancelPairPrompt();
  if (g_bleRunning) {
    uint16_t connH = g_connHandle;
    if (g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
      g_bleServer->disconnect(connH);
    }
    waitForBleCallbacksAndDisconnect();
    NimBLEDevice::stopAdvertising();
    NimBLEDevice::deleteAllBonds();
    if (skeyBleKbdHasNvsBonds()) {
      eraseBleBondNvsNamespace();
    }
    g_cachedBondCount = NimBLEDevice::getNumBonds();
    g_peerConnected = false;
    g_linkEncrypted = false;
    g_bleHostLeds = 0;
    return (g_cachedBondCount == 0) && !skeyBleKbdHasNvsBonds();
  }

  bool erased = eraseBleBondNvsNamespace();
  bool clean = erased && !skeyBleKbdHasNvsBonds();
  if (clean) {
    g_cachedBondCount = 0;
  }
  return clean;
}

bool skeyBleKbdSendReport(uint8_t modifiers, uint8_t keycode) {
  if (!skeyBleKbdIsConnected() || !g_inputReport || g_inputReport->getSubscribedCount() == 0) {
    return false;
  }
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
  uint32_t nowMs = static_cast<uint32_t>(millis());
  portENTER_CRITICAL(&g_bleMux);
  if (g_pairState.active && g_pairState.needConfirm && g_pairState.seq == expectedSeq) {
    g_pairState.decision = approve ? 1 : 0;
    g_pairState.active = false;
    if (!approve) {
      setDenyCooldownLocked(nowMs);
    }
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
