// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Zon0607

#include "skey_ble_kbd.h"
#include "skey_core.h"

#include <Arduino.h>
#include <NimBLEDevice.h>
#include <NimBLEHIDDevice.h>
#include "nimble/porting/nimble/include/nimble/nimble_port.h"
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
static constexpr uint32_t BLE_SPOOF_COOLDOWN_MS     = 10000UL;
static constexpr uint32_t BLE_UNENC_TIMEOUT_MS      = 5000UL;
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
static SemaphoreHandle_t     g_txSem             = nullptr;
static NimBLEServer*         g_bleServer         = nullptr;
static NimBLEHIDDevice*      g_bleHid            = nullptr;
static NimBLECharacteristic* g_inputReport       = nullptr;
static NimBLECharacteristic* g_outputReport      = nullptr;

static volatile bool         g_bleRunning        = false;
static volatile bool         g_stopping          = false;
static volatile int          g_activeCallbacks   = 0;
static volatile bool         g_peerConnected     = false;
static volatile bool         g_connWasBonded     = false;
static volatile bool         g_linkEncrypted     = false;
static volatile bool         g_inputSubscribed   = false;
static volatile bool         g_pairAllowed       = false;
static volatile uint16_t     g_connHandle        = BLE_HS_CONN_HANDLE_NONE;
static uint32_t              g_connGen           = 0;
static volatile uint8_t      g_bleHostLeds       = 0;
static volatile int          g_cachedBondCount   = -1;
static uint32_t              g_connectMs         = 0;
static uint32_t              g_pairWindowUntilMs = 0;
static uint32_t              g_pairDenyUntilMs   = 0;
static ble_addr_t            g_connPeerAddr      = {};
static ble_addr_t            g_spoofAddr         = {};
static uint32_t              g_spoofCooldownUntilMs = 0;

struct BleTxReq {
  uint16_t connH      = BLE_HS_CONN_HANDLE_NONE;
  uint16_t attrHandle = 0;
  uint32_t connGen    = 0;
  uint8_t  report[8]  = {0};
  bool     cancelled  = false;
  bool     ok         = false;
};
static BleTxReq             g_txReq;
static struct ble_npl_event g_txEv;
static bool                 g_txPending = false;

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

static uint32_t nextPairSeqLocked() {
  uint32_t s = ++g_pairState.seq;
  if (s == 0) s = ++g_pairState.seq;
  return s;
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

static int skeyBleStoreStatusFailClosed(struct ble_store_status_event* event, void* arg) {
  (void)event;
  (void)arg;
  return BLE_HS_ESTORE_CAP; // 拒絕滿載時靜默驅逐既有合法 bond
}

struct UntrustedBondList {
  ble_addr_t addrs[BLE_MAX_BONDS_CFG * 2];
  size_t     count = 0;
};

static bool sameBleAddr(const ble_addr_t& a, const ble_addr_t& b) {
  return a.type == b.type && memcmp(a.val, b.val, sizeof(a.val)) == 0;
}

static bool isSpoofCooldownLocked(const ble_addr_t& addr, uint32_t nowMs) {
  return (g_spoofCooldownUntilMs != 0) &&
         sameBleAddr(g_spoofAddr, addr) &&
         skey::isTimeActive(g_spoofCooldownUntilMs, nowMs);
}

static int collectUntrustedBondCb(int objType, union ble_store_value* val, void* cookie) {
  if ((objType != BLE_STORE_OBJ_TYPE_OUR_SEC && objType != BLE_STORE_OBJ_TYPE_PEER_SEC) ||
      !val || !cookie) {
    return 0;
  }
  const struct ble_store_value_sec& sec = val->sec;
  if (sec.authenticated && sec.sc && sec.key_size == 16) {
    return 0;
  }
  auto* list = static_cast<UntrustedBondList*>(cookie);
  for (size_t i = 0; i < list->count; ++i) {
    if (sameBleAddr(list->addrs[i], sec.peer_addr)) return 0;
  }
  if (list->count < (sizeof(list->addrs) / sizeof(list->addrs[0]))) {
    list->addrs[list->count++] = sec.peer_addr;
  }
  return 0;
}

static int liveBondCount() {
  ble_addr_t peers[BLE_MAX_BONDS_CFG];
  int numPeers = 0;
  int rc = ble_store_util_bonded_peers(peers, &numPeers, BLE_MAX_BONDS_CFG);
  if (rc != 0) return -1;
  return numPeers;
}

// NimBLE ble_sm_process_result() 先呼 onAuthenticationComplete 才 persist keys，故須於 persist 後與開機時清除未達標 bond
static void purgeUntrustedBonds() {
  UntrustedBondList bad;
  ble_store_iterate(BLE_STORE_OBJ_TYPE_OUR_SEC, collectUntrustedBondCb, &bad);
  ble_store_iterate(BLE_STORE_OBJ_TYPE_PEER_SEC, collectUntrustedBondCb, &bad);
  for (size_t i = 0; i < bad.count; ++i) {
    ble_gap_unpair(&bad.addrs[i]);
  }
  g_cachedBondCount = liveBondCount();
}

static bool isKnownBond(const ble_addr_t& addr) {
  ble_addr_t peers[BLE_MAX_BONDS_CFG];
  int numPeers = 0;
  if (ble_store_util_bonded_peers(peers, &numPeers, BLE_MAX_BONDS_CFG) != 0) {
    return false; // fail-closed
  }
  for (int i = 0; i < numPeers; ++i) {
    if (sameBleAddr(peers[i], addr)) return true;
  }
  return false;
}

static bool canAcceptNewPairing(uint32_t nowMs) {
  bool allow = false;
  portENTER_CRITICAL(&g_bleMux);
  allow = g_bleRunning && !g_stopping && g_pairAllowed &&
          isPairWindowOpenLocked(nowMs) && !isDenyCooldownLocked(nowMs);
  portEXIT_CRITICAL(&g_bleMux);
  if (!allow) return false;
  int bc = liveBondCount();
  return (bc >= 0) && (bc < BLE_MAX_BONDS_CFG);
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

static bool waitForBleCallbacksAndDisconnect() {
  uint32_t startMs = static_cast<uint32_t>(millis());
  while (static_cast<uint32_t>(millis() - startMs) < BLE_TEARDOWN_WAIT_MS) {
    int cbs = 0;
    bool txPend = false;
    portENTER_CRITICAL(&g_bleMux);
    cbs = g_activeCallbacks;
    txPend = g_txPending;
    portEXIT_CRITICAL(&g_bleMux);
    if (cbs == 0 && !txPend && !g_peerConnected) return true;
    delay(5);
  }
  int cbs = 0;
  bool txPend = false;
  portENTER_CRITICAL(&g_bleMux);
  cbs = g_activeCallbacks;
  txPend = g_txPending;
  portEXIT_CRITICAL(&g_bleMux);
  return (cbs == 0 && !txPend && !g_peerConnected);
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
    if (eOur != ESP_OK && eOur != ESP_ERR_NVS_NOT_FOUND) {
      nvs_close(h);
      return -1;
    }
    snprintf(key, sizeof(key), "peer_sec_%d", i);
    esp_err_t ePeer = nvs_get_blob(h, key, nullptr, &sz);
    if (ePeer != ESP_OK && ePeer != ESP_ERR_NVS_NOT_FOUND) {
      nvs_close(h);
      return -1;
    }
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

static void resetBleRuntimeState() {
  delete g_bleHid;
  g_bleServer = nullptr;
  g_bleHid = nullptr;
  g_inputReport = nullptr;
  g_outputReport = nullptr;
  g_connHandle = BLE_HS_CONN_HANDLE_NONE;
  g_peerConnected = false;
  g_connWasBonded = false;
  g_linkEncrypted = false;
  g_inputSubscribed = false;
  g_bleHostLeds = 0;
  portENTER_CRITICAL(&g_bleMux);
  g_connectMs = 0;
  g_connPeerAddr = {};
  g_spoofCooldownUntilMs = 0;
  g_txPending = false;
  g_txReq.cancelled = true;
  g_txReq.ok = false;
  skey::secureZero(g_txReq.report, sizeof(g_txReq.report));
  g_stopping = false;
  portEXIT_CRITICAL(&g_bleMux);
}

static void cleanupFailedStart() {
  portENTER_CRITICAL(&g_bleMux);
  g_bleRunning = false;
  g_pairWindowUntilMs = 0;
  portEXIT_CRITICAL(&g_bleMux);
  NimBLEDevice::stopAdvertising();
  NimBLEDevice::deinit(true);
  if (!NimBLEDevice::getInitialized()) {
    resetBleRuntimeState();
  }
}

class SkeyBleInputCallbacks : public NimBLECharacteristicCallbacks {
  void onSubscribe(NimBLECharacteristic* pCharacteristic, ble_gap_conn_desc* desc, uint16_t subValue) override {
    ScopedBleCbGuard cbGuard;
    (void)pCharacteristic;
    if (!g_bleRunning || g_stopping || !desc) return;
    portENTER_CRITICAL(&g_bleMux);
    if (desc->conn_handle == g_connHandle) {
      g_inputSubscribed = ((subValue & 0x0001U) != 0); // GATT CCCD notify bit
    }
    portEXIT_CRITICAL(&g_bleMux);
  }
};

static SkeyBleInputCallbacks g_inputCallbacks;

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
    uint32_t nowMs = static_cast<uint32_t>(millis());
    bool knownBond = isKnownBond(desc->peer_id_addr);
    if (knownBond) {
      bool spoofCooling = false;
      portENTER_CRITICAL(&g_bleMux);
      spoofCooling = isSpoofCooldownLocked(desc->peer_id_addr, nowMs);
      portEXIT_CRITICAL(&g_bleMux);
      if (spoofCooling) {
        pServer->disconnect(desc->conn_handle);
        return;
      }
    } else if (!canAcceptNewPairing(nowMs)) {
      pServer->disconnect(desc->conn_handle);
      return;
    }
    portENTER_CRITICAL(&g_bleMux);
    g_connHandle = desc->conn_handle;
    ++g_connGen;
    g_connWasBonded = knownBond;
    g_connPeerAddr = desc->peer_id_addr;
    g_peerConnected = true;
    g_linkEncrypted = isBleLinkTrusted(desc);
    g_bleHostLeds = 0;
    g_inputSubscribed = false;
    g_connectMs = nonZeroBleMs(nowMs);
    portEXIT_CRITICAL(&g_bleMux);
  }

  void onDisconnect(NimBLEServer* pServer, ble_gap_conn_desc* desc) override {
    ScopedBleCbGuard cbGuard;
    (void)pServer;
    (void)desc;
    portENTER_CRITICAL(&g_bleMux);
    g_connHandle = BLE_HS_CONN_HANDLE_NONE;
    ++g_connGen;
    g_connWasBonded = false;
    g_connPeerAddr = {};
    g_peerConnected = false;
    g_linkEncrypted = false;
    g_bleHostLeds = 0;
    g_inputSubscribed = false;
    g_connectMs = 0;
    portEXIT_CRITICAL(&g_bleMux);
    if (g_inputReport) {
      static const uint8_t kZeroReport[8] = {0};
      g_inputReport->setValue(kZeroReport, sizeof(kZeroReport));
    }
    skeyBleKbdCancelPairPrompt(false);
    purgeUntrustedBonds();
    if (g_bleRunning && !g_stopping &&
        (g_cachedBondCount > 0 || skeyBleKbdIsPairWindowOpen())) {
      NimBLEDevice::startAdvertising();
    }
  }

  void onAuthenticationComplete(ble_gap_conn_desc* desc) override {
    ScopedBleCbGuard cbGuard;
    uint32_t nowMs = static_cast<uint32_t>(millis());
    bool isCurrent = false;
    portENTER_CRITICAL(&g_bleMux);
    isCurrent = g_bleRunning && !g_stopping &&
                (desc != nullptr) &&
                (g_connHandle != BLE_HS_CONN_HANDLE_NONE) &&
                (desc->conn_handle == g_connHandle);
    if (isCurrent && g_pairState.active && !g_pairState.needConfirm) {
      clearPairStateLocked();
    }
    portEXIT_CRITICAL(&g_bleMux);
    if (!isCurrent) return;

    if (isBleLinkTrusted(desc)) {
      portENTER_CRITICAL(&g_bleMux);
      g_linkEncrypted = true;
      g_connectMs = 0;
      g_pairWindowUntilMs = 0;
      if (sameBleAddr(g_spoofAddr, desc->peer_id_addr)) {
        g_spoofCooldownUntilMs = 0;
      }
      portEXIT_CRITICAL(&g_bleMux);
    } else {
      portENTER_CRITICAL(&g_bleMux);
      g_linkEncrypted = false;
      bool wasBonded = g_connWasBonded;
      if (!wasBonded) {
        setDenyCooldownLocked(nowMs);
      } else {
        // 既有 bond 認證失敗不刪 bond，但對該 identity 設短冷卻以防冒用無限佔槽 DoS
        g_spoofAddr = desc->peer_id_addr;
        g_spoofCooldownUntilMs = nonZeroBleMs(nowMs + BLE_SPOOF_COOLDOWN_MS);
      }
      portEXIT_CRITICAL(&g_bleMux);
      // 未達標的新建 bond 將於 disconnect 後由 purgeUntrustedBonds() 清除（此處尚未 persist）；既有 bond 僅斷線不刪
      if (g_bleServer && desc->conn_handle != BLE_HS_CONN_HANDLE_NONE) {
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
    nextPairSeqLocked();
    g_pairState.active = true;
    g_pairState.needConfirm = false;
    g_pairState.passkey = pin;
    g_pairState.deadlineMs = nowMs + BLE_PAIR_TIMEOUT_MS;
    g_pairState.decision = -1;
    portEXIT_CRITICAL(&g_bleMux);
    return pin;
  }

  bool onConfirmPIN(uint32_t pin) override {
    // shortcut: NimBLE-Arduino 1.4.3 onConfirmPIN() is synchronous and blocks Core 0 up to 25s until user confirms or stop cancels; upgrade when migrating to NimBLE 2.x async auth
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
    mySeq = nextPairSeqLocked();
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

void skeyBleKbdSetPairAllowed(bool allowed) {
  portENTER_CRITICAL(&g_bleMux);
  g_pairAllowed = allowed;
  portEXIT_CRITICAL(&g_bleMux);
}

bool skeyBleKbdStart() {
  if (g_bleRunning) return true;
  if (g_stopping || NimBLEDevice::getInitialized()) return false;
  if (!g_pairSem) {
    g_pairSem = xSemaphoreCreateBinary();
    if (!g_pairSem) return false;
  }
  if (!g_txSem) {
    g_txSem = xSemaphoreCreateBinary();
    if (!g_txSem) return false;
  }

  NimBLEDevice::init("SKey Pro");
  ble_hs_cfg.store_status_cb = skeyBleStoreStatusFailClosed;
  NimBLEDevice::setPower(ESP_PWR_LVL_P3);
  NimBLEDevice::setSecurityAuth(true, true, true); // bonding, MITM, Secure Connections
  NimBLEDevice::setSecurityIOCap(BLE_HS_IO_DISPLAY_YESNO);
  NimBLEDevice::setSecurityInitKey(BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID);
  NimBLEDevice::setSecurityRespKey(BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID);
  purgeUntrustedBonds();

  g_bleServer = NimBLEDevice::createServer();
  if (!g_bleServer) {
    cleanupFailedStart();
    return false;
  }
  g_bleServer->setCallbacks(&g_serverCallbacks, false);
  g_bleServer->advertiseOnDisconnect(false);

  g_bleHid = new (std::nothrow) NimBLEHIDDevice(g_bleServer);
  if (!g_bleHid) {
    cleanupFailedStart();
    return false;
  }
  NimBLECharacteristic* mfr = g_bleHid->manufacturer();
  NimBLEService* hidSvc = g_bleHid->hidService();
  if (!mfr || !hidSvc) {
    cleanupFailedStart();
    return false;
  }
  mfr->setValue("SKey");
  g_bleHid->pnp(0x02, 0x303A, 0x40B1, 0x0310);
  g_bleHid->hidInfo(0x00, 0x03); // RemoteWake (bit0) | NormallyConnectable (bit1)
  g_bleHid->reportMap(const_cast<uint8_t*>(kBleKeyboardReportMap),
                      static_cast<uint16_t>(sizeof(kBleKeyboardReportMap)));

  g_inputReport = g_bleHid->inputReport(BLE_KBD_REPORT_ID);
  g_outputReport = g_bleHid->outputReport(BLE_KBD_REPORT_ID);
  if (!g_inputReport) {
    cleanupFailedStart();
    return false;
  }
  g_inputReport->setCallbacks(&g_inputCallbacks);
  if (g_outputReport) {
    g_outputReport->setCallbacks(&g_ledCallbacks);
  }
  g_bleHid->setBatteryLevel(100);
  g_bleHid->startServices();

  NimBLEAdvertising* pAdv = NimBLEDevice::getAdvertising();
  if (!pAdv) {
    cleanupFailedStart();
    return false;
  }
  pAdv->setAppearance(HID_KEYBOARD);
  pAdv->addServiceUUID(hidSvc->getUUID());
  pAdv->setScanResponse(true);
  pAdv->setMinPreferred(0x06);
  pAdv->setMaxPreferred(0x12);

  g_peerConnected = false;
  g_connWasBonded = false;
  g_linkEncrypted = false;
  g_inputSubscribed = false;
  g_bleHostLeds = 0;
  g_connHandle = BLE_HS_CONN_HANDLE_NONE;
  g_cachedBondCount = liveBondCount();

  portENTER_CRITICAL(&g_bleMux);
  g_connectMs = 0;
  g_connPeerAddr = {};
  g_spoofCooldownUntilMs = 0;
  g_txPending = false;
  g_txReq.cancelled = false;
  g_txReq.ok = false;
  skey::secureZero(g_txReq.report, sizeof(g_txReq.report));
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
  skeyBleKbdCancelPairPrompt(false);
  if (!wasRunning) {
    portENTER_CRITICAL(&g_bleMux);
    g_stopping = false;
    portEXIT_CRITICAL(&g_bleMux);
    return;
  }

  NimBLEDevice::stopAdvertising();
  uint16_t connH = g_connHandle;
  if (g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
    g_bleServer->disconnect(connH);
  }
  waitForBleCallbacksAndDisconnect();

  // clearAll=true 釋放 NimBLE/BT 佔用 RAM 與 controller Resolving List
  NimBLEDevice::deinit(true);
  if (!NimBLEDevice::getInitialized()) {
    resetBleRuntimeState();
  } else {
    portENTER_CRITICAL(&g_bleMux);
    g_stopping = false;
    portEXIT_CRITICAL(&g_bleMux);
  }
}

bool skeyBleKbdIsRunning() {
  return g_bleRunning;
}

bool skeyBleKbdOpenPairWindow(uint32_t durationMs) {
  if (!g_bleRunning || g_stopping || durationMs == 0) return false;
  int bc = skeyBleKbdBondCount();
  if (bc < 0 || bc >= BLE_MAX_BONDS_CFG) return false;
  if (g_peerConnected) {
    uint16_t connH = g_connHandle;
    if (g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
      g_bleServer->disconnect(connH);
    }
    if (!waitForBleCallbacksAndDisconnect()) return false;
  }
  uint32_t nowMs = static_cast<uint32_t>(millis());
  portENTER_CRITICAL(&g_bleMux);
  g_pairWindowUntilMs = nonZeroBleMs(nowMs + durationMs);
  g_pairDenyUntilMs = 0;
  portEXIT_CRITICAL(&g_bleMux);
  if (!NimBLEDevice::startAdvertising()) {
    portENTER_CRITICAL(&g_bleMux);
    g_pairWindowUntilMs = 0;
    portEXIT_CRITICAL(&g_bleMux);
    return false;
  }
  return true;
}

void skeyBleKbdClosePairWindow() {
  portENTER_CRITICAL(&g_bleMux);
  g_pairWindowUntilMs = 0;
  portEXIT_CRITICAL(&g_bleMux);
  if (g_bleRunning && !g_stopping && !g_peerConnected && g_cachedBondCount == 0) {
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
  bool unencTimeout = false;
  portENTER_CRITICAL(&g_bleMux);
  if (g_pairWindowUntilMs != 0 && !skey::isTimeActive(g_pairWindowUntilMs, nowMs)) {
    expired = true;
  }
  if (g_peerConnected && !g_linkEncrypted && !g_pairState.active &&
      g_connectMs != 0 && static_cast<uint32_t>(nowMs - g_connectMs) >= BLE_UNENC_TIMEOUT_MS) {
    unencTimeout = true;
    g_connectMs = 0;
    if (g_connWasBonded) {
      g_spoofAddr = g_connPeerAddr;
      g_spoofCooldownUntilMs = nonZeroBleMs(nowMs + BLE_SPOOF_COOLDOWN_MS);
    }
  }
  portEXIT_CRITICAL(&g_bleMux);
  if (expired) {
    skeyBleKbdClosePairWindow();
  }
  if (unencTimeout) {
    uint16_t connH = g_connHandle;
    if (g_bleServer && connH != BLE_HS_CONN_HANDLE_NONE) {
      g_bleServer->disconnect(connH);
    }
  }
}

bool skeyBleKbdIsConnected() {
  return g_bleRunning && !g_stopping && g_peerConnected && g_linkEncrypted;
}

uint8_t skeyBleKbdGetHostLeds() {
  return g_bleHostLeds;
}

int skeyBleKbdBondCount() {
  if (g_bleRunning && !g_stopping) {
    // ble_sm_persist_keys() runs after onAuthenticationComplete(), so query live store on Core 1 (fail-closed -1)
    g_cachedBondCount = liveBondCount();
    return g_cachedBondCount;
  }
  g_cachedBondCount = countNvsBondsLocked();
  return g_cachedBondCount;
}

bool skeyBleKbdClearBonds() {
  bool wasRunning = g_bleRunning;
  skeyBleKbdClosePairWindow();
  skeyBleKbdCancelPairPrompt(false);
  if (wasRunning) {
    skeyBleKbdStop();
  }
  if (NimBLEDevice::getInitialized()) {
    return false;
  }
  bool erased = eraseBleBondNvsNamespace();
  bool clean = erased && !skeyBleKbdHasNvsBonds();
  if (!clean) {
    return false;
  }
  g_cachedBondCount = 0;
  portENTER_CRITICAL(&g_bleMux);
  g_spoofCooldownUntilMs = 0;
  portEXIT_CRITICAL(&g_bleMux);
  if (wasRunning) {
    return skeyBleKbdStart();
  }
  return true;
}

static void bleHostTxCb(struct ble_npl_event* ev) {
  // 在 NimBLE host task（Core 0）內序列化執行驗證與 notify，根除 conn_handle 重用 TOCTOU
  ScopedBleCbGuard cbGuard;
  auto* req = static_cast<BleTxReq*>(ble_npl_event_get_arg(ev));
  bool sent = false;
  if (req) {
    bool allowed = false;
    uint8_t localReport[8] = {0};
    portENTER_CRITICAL(&g_bleMux);
    allowed = !req->cancelled && g_bleRunning && !g_stopping && g_peerConnected && g_linkEncrypted &&
              g_inputSubscribed && g_connHandle == req->connH && g_connGen == req->connGen;
    if (allowed) {
      memcpy(localReport, req->report, sizeof(localReport));
    }
    skey::secureZero(req->report, sizeof(req->report));
    portEXIT_CRITICAL(&g_bleMux);
    if (allowed) {
      ble_gap_conn_desc desc;
      if (ble_gap_conn_find(req->connH, &desc) == 0 && isBleLinkTrusted(&desc)) {
        os_mbuf* om = ble_hs_mbuf_from_flat(localReport, static_cast<uint16_t>(sizeof(localReport)));
        if (om) {
          sent = (ble_gatts_notify_custom(req->connH, req->attrHandle, om) == 0);
        }
      }
    }
    skey::secureZero(localReport, sizeof(localReport));
    portENTER_CRITICAL(&g_bleMux);
    req->ok = sent;
    g_txPending = false;
    portEXIT_CRITICAL(&g_bleMux);
  } else {
    portENTER_CRITICAL(&g_bleMux);
    g_txPending = false;
    portEXIT_CRITICAL(&g_bleMux);
  }
  if (g_txSem) {
    xSemaphoreGive(g_txSem);
  }
}

bool skeyBleKbdSendReport(uint8_t modifiers, uint8_t keycode) {
  if (!g_txSem) return false;
  uint16_t connH = BLE_HS_CONN_HANDLE_NONE;
  uint16_t attrHandle = 0;
  uint32_t connGen = 0;
  bool ready = false;
  portENTER_CRITICAL(&g_bleMux);
  if (!g_txPending && g_bleRunning && !g_stopping && g_peerConnected && g_linkEncrypted &&
      g_inputSubscribed && g_inputReport && g_connHandle != BLE_HS_CONN_HANDLE_NONE) {
    connH = g_connHandle;
    attrHandle = g_inputReport->getHandle();
    connGen = g_connGen;
    if (attrHandle != 0) {
      g_txPending = true;
      ready = true;
    }
  }
  portEXIT_CRITICAL(&g_bleMux);
  if (!ready) {
    return false;
  }
  while (xSemaphoreTake(g_txSem, 0) == pdTRUE) {}
  g_txReq.connH = connH;
  g_txReq.attrHandle = attrHandle;
  g_txReq.connGen = connGen;
  memset(g_txReq.report, 0, sizeof(g_txReq.report));
  g_txReq.report[0] = modifiers;
  g_txReq.report[2] = keycode;
  g_txReq.cancelled = false;
  g_txReq.ok = false;

  ble_npl_event_init(&g_txEv, bleHostTxCb, &g_txReq);
  ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &g_txEv);

  if (xSemaphoreTake(g_txSem, pdMS_TO_TICKS(500)) != pdTRUE) {
    portENTER_CRITICAL(&g_bleMux);
    g_txReq.cancelled = true;
    skey::secureZero(g_txReq.report, sizeof(g_txReq.report));
    portEXIT_CRITICAL(&g_bleMux);
    return false;
  }
  bool ok = false;
  portENTER_CRITICAL(&g_bleMux);
  ok = g_txReq.ok;
  portEXIT_CRITICAL(&g_bleMux);
  return ok;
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
    g_pairState.passkey = 0;
    if (approve) {
      g_connectMs = nonZeroBleMs(nowMs); // 重置未加密逾時，給 SMP 核准後完成加密的寬限視窗
    } else {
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

void skeyBleKbdCancelPairPrompt(bool triggerCooldown) {
  bool wake = false;
  bool disconnectPeer = false;
  uint16_t connH = BLE_HS_CONN_HANDLE_NONE;
  uint32_t nowMs = static_cast<uint32_t>(millis());
  portENTER_CRITICAL(&g_bleMux);
  if (g_pairState.active) {
    g_pairState.decision = 0;
    g_pairState.active = false;
    g_pairState.passkey = 0;
    if (triggerCooldown) {
      setDenyCooldownLocked(nowMs);
    }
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
