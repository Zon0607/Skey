// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#include "fido/fido_usb.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include "sdkconfig.h"

#if CONFIG_TINYUSB_ENABLED

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "esp32-hal-tinyusb.h"
#include "device/usbd.h"
#include "device/usbd_pvt.h"
#include "class/hid/hid.h"

// ============================================================
// 標準 34-byte FIDO CTAPHID Report Descriptor（無 Report ID）
// Usage Page: 0xF1D0 (FIDO Alliance), Usage: 0x01 (CTAPHID)
// IN/OUT 固定 64 bytes，符合 CTAP2.1 §11.2.9
// ============================================================
static const uint8_t kFidoReportDescriptor[34] = {
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
    0x09, 0x01,       // Usage (CTAPHID 0x01)
    0xA1, 0x01,       // Collection (Application)
    0x09, 0x20,       //   Usage (Input Report Data 0x20)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x81, 0x02,       //   Input (Data, Var, Abs)
    0x09, 0x21,       //   Usage (Output Report Data 0x21)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x91, 0x02,       //   Output (Data, Var, Abs)
    0xC0              // End Collection
};

static constexpr size_t   kFidoPktSize    = 64;

static inline void wipeBuf(void* p, size_t n) {
  volatile uint8_t* z = static_cast<volatile uint8_t*>(p);
  for (size_t i = 0; i < n; ++i) z[i] = 0;
}
static constexpr size_t   kRxQueueDepth   = 16;
static constexpr size_t   kTxQueueDepth   = 32;
static constexpr uint8_t  kInvalidItfNum  = 0xFF;

static volatile bool     s_fidoEnabled  = false;
static volatile bool     s_mounted      = false;
static volatile bool     s_txBusy       = false;
static volatile bool     s_rxArmed      = false;
static volatile uint32_t s_rxCount      = 0;
static volatile uint32_t s_txCount      = 0;

static uint8_t s_fidoItfNum = kInvalidItfNum;
static uint8_t s_rhport     = 0;
static uint8_t s_epIn       = 0;
static uint8_t s_epOut      = 0;
static uint8_t s_idleRate   = 0;
static uint8_t s_protoMode  = HID_PROTOCOL_REPORT;

static tusb_hid_descriptor_hid_t s_hidDesc = {};
static QueueHandle_t s_rxQueue = nullptr;
static QueueHandle_t s_txQueue = nullptr;
static SemaphoreHandle_t s_txMutex = nullptr;
static StaticQueue_t s_rxQueueStruct;
static StaticQueue_t s_txQueueStruct;
alignas(uint32_t) static uint8_t s_rxQueueStorage[kRxQueueDepth * kFidoPktSize] = {0};
alignas(uint32_t) static uint8_t s_txQueueStorage[kTxQueueDepth * kFidoPktSize] = {0};

CFG_TUSB_MEM_ALIGN static uint8_t s_rxDmaBuf[kFidoPktSize]  = {0};
CFG_TUSB_MEM_ALIGN static uint8_t s_txDmaBuf[kFidoPktSize]  = {0};
CFG_TUSB_MEM_ALIGN static uint8_t s_ctrlRxBuf[kFidoPktSize] = {0};

static void wipeStaticQueue(QueueHandle_t q, uint8_t* storage, size_t storageLen) {
  if (q) {
    uint8_t discard[kFidoPktSize];
    while (xQueueReceive(q, discard, 0) == pdTRUE) {}
    wipeBuf(discard, sizeof(discard));
    xQueueReset(q);
  }
  if (storage && storageLen > 0) {
    wipeBuf(storage, storageLen);
  }
  if (q) {
    xQueueReset(q);
  }
}

static void ctaphid_init(void) {
  s_mounted = false;
  s_txBusy = false;
  s_rxArmed = false;
  s_epIn = 0;
  s_epOut = 0;
  s_idleRate = 0;
  s_protoMode = HID_PROTOCOL_REPORT;
}

static void ctaphid_reset(uint8_t rhport) {
  (void)rhport;
  s_mounted = false;
  s_txBusy = false;
  s_rxArmed = false;
  s_epIn = 0;
  s_epOut = 0;
  // tud_task is the sole RX producer; FreeRTOS copies under queue spinlock so once drained empty, storage is quiescent (no RX mutex: blocking consumer must not stall reset).
  wipeStaticQueue(s_rxQueue, s_rxQueueStorage, sizeof(s_rxQueueStorage));
  // Serialize s_txQueue wipe against concurrent skeyFidoUsbSendPacket() on fidoTaskMain
  if (s_txMutex && xSemaphoreTake(s_txMutex, portMAX_DELAY) == pdTRUE) {
    wipeStaticQueue(s_txQueue, s_txQueueStorage, sizeof(s_txQueueStorage));
    xSemaphoreGive(s_txMutex);
  }
  wipeBuf(s_rxDmaBuf, sizeof(s_rxDmaBuf));
  wipeBuf(s_txDmaBuf, sizeof(s_txDmaBuf));
  wipeBuf(s_ctrlRxBuf, sizeof(s_ctrlRxBuf));
}

static uint16_t ctaphid_open(uint8_t rhport, tusb_desc_interface_t const* desc_intf,
                             uint16_t max_len) {
  // 關鍵守護：TinyUSB 會先呼叫 _app_driver，必須嚴格比對介面編號避免搶走鍵盤介面
  if (!s_fidoEnabled || !desc_intf ||
      desc_intf->bInterfaceClass != TUSB_CLASS_HID ||
      desc_intf->bInterfaceNumber != s_fidoItfNum) {
    return 0;
  }

  if (max_len < TUD_HID_INOUT_DESC_LEN) {
    return 0;
  }

  uint8_t const* p_desc = tu_desc_next(desc_intf);
  if (tu_desc_type(p_desc) != HID_DESC_TYPE_HID ||
      tu_desc_len(p_desc) < sizeof(tusb_hid_descriptor_hid_t)) {
    return 0;
  }
  memcpy(&s_hidDesc, p_desc, sizeof(tusb_hid_descriptor_hid_t));

  p_desc = tu_desc_next(p_desc);
  uint8_t ep_out = 0;
  uint8_t ep_in = 0;
  if (!usbd_open_edpt_pair(rhport, p_desc, 2, TUSB_XFER_INTERRUPT, &ep_out, &ep_in)) {
    return 0;
  }

  s_rhport = rhport;
  s_epOut = ep_out;
  s_epIn = ep_in;
  s_txBusy = false;
  s_mounted = true;

  s_rxArmed = usbd_edpt_xfer(rhport, s_epOut, s_rxDmaBuf, kFidoPktSize);
  if (!s_rxArmed) {
    s_mounted = false;
    return 0;
  }

  return TUD_HID_INOUT_DESC_LEN;
}

static bool ctaphid_control_xfer_cb(uint8_t rhport, uint8_t stage,
                                    tusb_control_request_t const* request) {
  if (!s_fidoEnabled || !request || request->wIndex != s_fidoItfNum) {
    return false;
  }

  if (request->bmRequestType_bit.type == TUSB_REQ_TYPE_STANDARD) {
    if (request->bRequest == TUSB_REQ_GET_DESCRIPTOR) {
      uint8_t descType = static_cast<uint8_t>(request->wValue >> 8);
      if (stage == CONTROL_STAGE_SETUP) {
        if (descType == HID_DESC_TYPE_REPORT) {
          return tud_control_xfer(rhport, request,
                                  const_cast<uint8_t*>(kFidoReportDescriptor),
                                  sizeof(kFidoReportDescriptor));
        }
        if (descType == HID_DESC_TYPE_HID) {
          return tud_control_xfer(rhport, request, &s_hidDesc, sizeof(s_hidDesc));
        }
        return false;
      }
      return true;
    }
    return false;
  }

  if (request->bmRequestType_bit.type == TUSB_REQ_TYPE_CLASS) {
    switch (request->bRequest) {
      case HID_REQ_CONTROL_SET_IDLE:
        if (stage == CONTROL_STAGE_SETUP) {
          s_idleRate = static_cast<uint8_t>(request->wValue >> 8);
          return tud_control_status(rhport, request);
        }
        return true;

      case HID_REQ_CONTROL_GET_IDLE:
        if (stage == CONTROL_STAGE_SETUP) {
          return tud_control_xfer(rhport, request, &s_idleRate, 1);
        }
        return true;

      case HID_REQ_CONTROL_GET_PROTOCOL:
        if (stage == CONTROL_STAGE_SETUP) {
          return tud_control_xfer(rhport, request, &s_protoMode, 1);
        }
        return true;

      case HID_REQ_CONTROL_SET_PROTOCOL:
        if (stage == CONTROL_STAGE_SETUP) {
          return tud_control_status(rhport, request);
        }
        return true;

      case HID_REQ_CONTROL_SET_REPORT:
        if (stage == CONTROL_STAGE_SETUP) {
          uint16_t rxLen = (request->wLength < kFidoPktSize)
                               ? request->wLength
                               : static_cast<uint16_t>(kFidoPktSize);
          memset(s_ctrlRxBuf, 0, sizeof(s_ctrlRxBuf));
          return tud_control_xfer(rhport, request, s_ctrlRxBuf, rxLen);
        }
        if (stage == CONTROL_STAGE_DATA) {
          if (s_rxQueue && request->wLength > 0) {
            uint8_t pkt[kFidoPktSize] = {0};
            size_t copyLen = (request->wLength < kFidoPktSize)
                                 ? request->wLength
                                 : kFidoPktSize;
            memcpy(pkt, s_ctrlRxBuf, copyLen);
            wipeBuf(s_ctrlRxBuf, sizeof(s_ctrlRxBuf));
            if (xQueueSend(s_rxQueue, pkt, 0) == pdTRUE) {
              s_rxCount = s_rxCount + 1;
            }
            wipeBuf(pkt, sizeof(pkt));
          }
          return true;
        }
        return true;

      default:
        return false;
    }
  }

  return false;
}

static bool ctaphid_xfer_cb(uint8_t rhport, uint8_t ep_addr, xfer_result_t result,
                            uint32_t xferred_bytes) {
  if (ep_addr == s_epOut) {
    if (result == XFER_RESULT_SUCCESS && xferred_bytes > 0 && s_rxQueue) {
      uint8_t pkt[kFidoPktSize] = {0};
      size_t copyLen = (xferred_bytes < kFidoPktSize) ? xferred_bytes : kFidoPktSize;
      memcpy(pkt, s_rxDmaBuf, copyLen);
      wipeBuf(s_rxDmaBuf, sizeof(s_rxDmaBuf));
      if (xQueueSend(s_rxQueue, pkt, 0) == pdTRUE) {
        s_rxCount = s_rxCount + 1;
      }
      wipeBuf(pkt, sizeof(pkt));
    } else {
      wipeBuf(s_rxDmaBuf, sizeof(s_rxDmaBuf));
    }
    s_rxArmed = (s_mounted && s_epOut != 0)
                    ? usbd_edpt_xfer(rhport, s_epOut, s_rxDmaBuf, kFidoPktSize)
                    : false;
    return true;
  }

  if (ep_addr == s_epIn) {
    if (s_mounted && s_txQueue &&
        xQueueReceive(s_txQueue, s_txDmaBuf, 0) == pdTRUE) {
      if (usbd_edpt_xfer(rhport, s_epIn, s_txDmaBuf, kFidoPktSize)) {
        s_txCount = s_txCount + 1;
      } else {
        wipeBuf(s_txDmaBuf, sizeof(s_txDmaBuf));
        s_txBusy = false;
      }
    } else {
      wipeBuf(s_txDmaBuf, sizeof(s_txDmaBuf));
      s_txBusy = false;
    }
    return true;
  }

  return false;
}

static void ctaphid_rx_kick_usbd(void* param) {
  (void)param;
  if (!s_mounted || s_rxArmed || s_epOut == 0) return;
  if (!usbd_edpt_ready(s_rhport, s_epOut)) return;
  s_rxArmed = usbd_edpt_xfer(s_rhport, s_epOut, s_rxDmaBuf, kFidoPktSize);
}

static void ctaphid_tx_kick_usbd(void* param) {
  (void)param;
  if (!s_mounted || s_txBusy || s_epIn == 0 || !s_txQueue) return;
  if (!usbd_edpt_ready(s_rhport, s_epIn)) return;

  if (xQueueReceive(s_txQueue, s_txDmaBuf, 0) == pdTRUE) {
    s_txBusy = true;
    if (usbd_edpt_xfer(s_rhport, s_epIn, s_txDmaBuf, kFidoPktSize)) {
      s_txCount = s_txCount + 1;
    } else {
      wipeBuf(s_txDmaBuf, sizeof(s_txDmaBuf));
      s_txBusy = false;
    }
  }
}

static const usbd_class_driver_t s_ctaphidDriver = {
#if CFG_TUSB_DEBUG >= CFG_TUD_LOG_LEVEL
    .name            = "CTAPHID",
#endif
    .init            = ctaphid_init,
    .reset           = ctaphid_reset,
    .open            = ctaphid_open,
    .control_xfer_cb = ctaphid_control_xfer_cb,
    .xfer_cb         = ctaphid_xfer_cb,
    .sof             = nullptr,
};

extern "C" usbd_class_driver_t const* usbd_app_driver_get_cb(uint8_t* driver_count) {
  if (driver_count) *driver_count = 1;
  return &s_ctaphidDriver;
}

extern "C" uint16_t skey_fido_load_descriptor(uint8_t* dst, uint8_t* itf) {
  if (!dst || !itf) return 0;

  uint8_t strIdx = tinyusb_add_string_descriptor("SKey FIDO2");
  uint8_t epIn = tinyusb_get_free_in_endpoint();
  if (epIn == 0) return 0;
  uint8_t epOut = tinyusb_get_free_out_endpoint();
  if (epOut == 0) return 0;

  s_fidoItfNum = *itf;
  uint8_t desc[TUD_HID_INOUT_DESC_LEN] = {
      TUD_HID_INOUT_DESCRIPTOR(*itf, strIdx, HID_ITF_PROTOCOL_NONE,
                               sizeof(kFidoReportDescriptor), epOut,
                               static_cast<uint8_t>(0x80U | epIn),
                               kFidoPktSize, 5)
  };
  *itf += 1;
  memcpy(dst, desc, TUD_HID_INOUT_DESC_LEN);
  return TUD_HID_INOUT_DESC_LEN;
}

bool skeyFidoUsbInit() {
  if (!s_rxQueue) {
    s_rxQueue = xQueueCreateStatic(kRxQueueDepth, kFidoPktSize,
                                   s_rxQueueStorage, &s_rxQueueStruct);
  }
  if (!s_txQueue) {
    s_txQueue = xQueueCreateStatic(kTxQueueDepth, kFidoPktSize,
                                   s_txQueueStorage, &s_txQueueStruct);
  }
  if (!s_txMutex) {
    s_txMutex = xSemaphoreCreateMutex();
  }
  if (!s_rxQueue || !s_txQueue || !s_txMutex) {
    return false;
  }

  s_fidoEnabled = true;
  return tinyusb_enable_interface(USB_INTERFACE_CUSTOM, TUD_HID_INOUT_DESC_LEN,
                                  skey_fido_load_descriptor) == ESP_OK;
}

bool skeyFidoUsbReceivePacket(uint8_t outPkt[64], uint32_t waitMs) {
  if (!outPkt || !s_rxQueue) return false;
  if (s_mounted && !s_rxArmed) {
    usbd_defer_func(ctaphid_rx_kick_usbd, nullptr, false);
  }
  return xQueueReceive(s_rxQueue, outPkt, pdMS_TO_TICKS(waitMs)) == pdTRUE;
}

bool skeyFidoUsbSendPacket(const uint8_t pkt[64], uint32_t timeoutMs) {
  if (!pkt || !s_mounted || !s_txQueue || !s_txMutex) return false;
  TickType_t start = xTaskGetTickCount();
  TickType_t maxWait = pdMS_TO_TICKS(timeoutMs);
  TickType_t maxLockSlice = pdMS_TO_TICKS(10);
  if (maxLockSlice == 0) maxLockSlice = 1;
  TickType_t delayStep = pdMS_TO_TICKS(1);
  if (delayStep == 0) delayStep = 1;
  for (;;) {
    TickType_t elapsed = xTaskGetTickCount() - start;
    TickType_t rem = (elapsed < maxWait) ? (maxWait - elapsed) : 0;
    TickType_t lockWait = (rem < maxLockSlice) ? rem : maxLockSlice;
    if (xSemaphoreTake(s_txMutex, lockWait) == pdTRUE) {
      if (!s_mounted) {
        xSemaphoreGive(s_txMutex);
        return false;
      }
      BaseType_t ok = xQueueSend(s_txQueue, pkt, 0);
      xSemaphoreGive(s_txMutex);
      if (ok == pdTRUE) {
        usbd_defer_func(ctaphid_tx_kick_usbd, nullptr, false);
        return true;
      }
    }
    if ((xTaskGetTickCount() - start) >= maxWait) {
      return false;
    }
    vTaskDelay(delayStep);
  }
}

bool skeyFidoUsbIsMounted() {
  return s_mounted;
}

void skeyFidoUsbGetStats(uint32_t& rxCount, uint32_t& txCount,
                         uint8_t& itfNum, uint8_t& epIn, uint8_t& epOut) {
  rxCount = s_rxCount;
  txCount = s_txCount;
  itfNum = s_fidoItfNum;
  epIn = s_epIn;
  epOut = s_epOut;
}

#else

bool skeyFidoUsbInit() { return false; }
bool skeyFidoUsbReceivePacket(uint8_t[64], uint32_t) { return false; }
bool skeyFidoUsbSendPacket(const uint8_t[64], uint32_t) { return false; }
bool skeyFidoUsbIsMounted() { return false; }
void skeyFidoUsbGetStats(uint32_t& rx, uint32_t& tx, uint8_t& itf, uint8_t& epIn, uint8_t& epOut) {
  rx = 0; tx = 0; itf = 0xFF; epIn = 0; epOut = 0;
}

#endif // CONFIG_TINYUSB_ENABLED
#endif // ARDUINO_ARCH_ESP32
