// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#include "skey_webusb.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include "sdkconfig.h"

#if CONFIG_TINYUSB_ENABLED && CONFIG_TINYUSB_VENDOR_ENABLED

#include <string.h>
#include "USBVendor.h"
#include "esp32-hal-tinyusb.h"
#include "skey_core.h"
#include "tusb.h"

static constexpr uint8_t  VENDOR_REQUEST_WEBUSB    = 1;
static constexpr uint8_t  VENDOR_REQUEST_MICROSOFT = 2;
static constexpr uint16_t MS_OS_20_DESC_LEN        = 0xB2;
static constexpr size_t   WEBUSB_LINE_MAX          = 1536;

// MS OS 2.0 WinUSB 描述符（bFirstInterface 位於 offset 22 / 0x16，啟動時動態填入）
// 避免 Arduino-ESP32 2.0.17 內建寫死 bFirstInterface = 0 而劫持 Keyboard 介面
static uint8_t s_msOs20Desc[MS_OS_20_DESC_LEN] = {
    // Set header (10B)
    U16_TO_U8S_LE(0x000A), U16_TO_U8S_LE(MS_OS_20_SET_HEADER_DESCRIPTOR),
    U32_TO_U8S_LE(0x06030000), U16_TO_U8S_LE(MS_OS_20_DESC_LEN),

    // Configuration subset header (8B)
    U16_TO_U8S_LE(0x0008), U16_TO_U8S_LE(MS_OS_20_SUBSET_HEADER_CONFIGURATION),
    0, 0, U16_TO_U8S_LE(MS_OS_20_DESC_LEN - 0x0A),

    // Function subset header (8B) — offset 22 為 bFirstInterface
    U16_TO_U8S_LE(0x0008), U16_TO_U8S_LE(MS_OS_20_SUBSET_HEADER_FUNCTION),
    0, 0, U16_TO_U8S_LE(MS_OS_20_DESC_LEN - 0x0A - 0x08),

    // Compatible ID descriptor (20B)
    U16_TO_U8S_LE(0x0014), U16_TO_U8S_LE(MS_OS_20_FEATURE_COMPATBLE_ID),
    'W', 'I', 'N', 'U', 'S', 'B', 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,

    // Registry property descriptor (DeviceInterfaceGUIDs)
    U16_TO_U8S_LE(MS_OS_20_DESC_LEN - 0x0A - 0x08 - 0x08 - 0x14),
    U16_TO_U8S_LE(MS_OS_20_FEATURE_REG_PROPERTY),
    U16_TO_U8S_LE(0x0007), U16_TO_U8S_LE(0x002A),
    'D', 0x00, 'e', 0x00, 'v', 0x00, 'i', 0x00, 'c', 0x00, 'e', 0x00, 'I', 0x00,
    'n', 0x00, 't', 0x00, 'e', 0x00, 'r', 0x00, 'f', 0x00, 'a', 0x00, 'c', 0x00,
    'e', 0x00, 'G', 0x00, 'U', 0x00, 'I', 0x00, 'D', 0x00, 's', 0x00, 0x00, 0x00,
    U16_TO_U8S_LE(0x0050),
    '{', 0x00, '9', 0x00, '7', 0x00, '5', 0x00, 'F', 0x00, '4', 0x00, '4', 0x00, 'D', 0x00,
    '9', 0x00, '-', 0x00, '0', 0x00, 'D', 0x00, '0', 0x00, '8', 0x00, '-', 0x00, '4', 0x00,
    '3', 0x00, 'F', 0x00, 'D', 0x00, '-', 0x00, '8', 0x00, 'B', 0x00, '3', 0x00, 'E', 0x00,
    '-', 0x00, '1', 0x00, '2', 0x00, '7', 0x00, 'C', 0x00, 'A', 0x00, '8', 0x00, 'A', 0x00,
    'F', 0x00, 'F', 0x00, 'F', 0x00, '9', 0x00, 'D', 0x00, '}', 0x00, 0x00, 0x00, 0x00, 0x00
};

struct WebUsbUrlDesc {
  uint8_t bLength;
  uint8_t bDescriptorType;
  uint8_t bScheme; // 1 = https://
  char    url[64];
} __attribute__((packed));

static WebUsbUrlDesc s_urlDesc = {
    3,
    3,
    1,
    "zon0607.github.io/Skey"
};

static USBVendor*    s_vendor         = nullptr;
static volatile bool s_landingEnabled = true;
static char       s_lineBuf[WEBUSB_LINE_MAX];
static size_t     s_lineLen     = 0;
static bool       s_lineDrop    = false;

static bool webUsbControlRequestCb(uint8_t rhport, uint8_t stage,
                                   arduino_usb_control_request_t const* request) {
  if (!request || !s_vendor) return false;
  if (request->bRequest == VENDOR_REQUEST_WEBUSB) {
    if (!s_landingEnabled) return false;
    if (stage == CONTROL_STAGE_SETUP) {
      s_urlDesc.bLength = static_cast<uint8_t>(3 + strlen(s_urlDesc.url));
      return s_vendor->sendResponse(rhport, request, &s_urlDesc, s_urlDesc.bLength);
    }
    return true;
  }
  if (request->bRequest == VENDOR_REQUEST_MICROSOFT && request->wIndex == 7) {
    if (stage == CONTROL_STAGE_SETUP) {
      return s_vendor->sendResponse(rhport, request, s_msOs20Desc, MS_OS_20_DESC_LEN);
    }
    return true;
  }
  return false;
}

bool skeyWebUsbInit(uint8_t expectedItfNum, bool enableLandingPage) {
  s_landingEnabled = enableLandingPage;
  if (s_vendor) return true;
  s_msOs20Desc[22] = expectedItfNum;
  s_vendor = new USBVendor(64);
  if (!s_vendor) return false;
  s_vendor->onRequest(webUsbControlRequestCb);
  s_vendor->setRxBufferSize(2048);
  s_vendor->begin();
  s_lineLen = 0;
  s_lineDrop = false;
  return true;
}

void skeyWebUsbSetLandingEnabled(bool enabled) {
  s_landingEnabled = enabled;
}

bool skeyWebUsbIsMounted() {
  return s_vendor && s_vendor->mounted();
}

void skeyWebUsbResetRx() {
  skey::secureZero(s_lineBuf, sizeof(s_lineBuf));
  s_lineLen = 0;
  s_lineDrop = false;
  if (s_vendor) {
    while (s_vendor->available() > 0) {
      (void)s_vendor->read();
    }
  }
}

bool skeyWebUsbPollLine(char* outBuf, size_t maxLen) {
  if (!s_vendor || !outBuf || maxLen < 2) return false;
  while (s_vendor->available() > 0) {
    int c = s_vendor->read();
    if (c < 0) break;
    if (c == '\r') continue;
    if (c == '\n') {
      if (s_lineDrop || s_lineLen == 0) {
        s_lineLen = 0;
        s_lineDrop = false;
        continue;
      }
      size_t copyLen = (s_lineLen < maxLen - 1) ? s_lineLen : (maxLen - 1);
      memcpy(outBuf, s_lineBuf, copyLen);
      outBuf[copyLen] = '\0';
      skey::secureZero(s_lineBuf, s_lineLen);
      s_lineLen = 0;
      return true;
    }
    if (s_lineDrop) continue;
    if (s_lineLen >= sizeof(s_lineBuf) - 1) {
      skey::secureZero(s_lineBuf, s_lineLen);
      s_lineLen = 0;
      s_lineDrop = true;
      continue;
    }
    s_lineBuf[s_lineLen++] = static_cast<char>(c);
  }
  return false;
}

static bool writeChunkWithTimeout(const uint8_t* data, size_t len, uint32_t timeoutMs) {
  if (!s_vendor || !s_vendor->mounted()) return false;
  size_t sent = 0;
  unsigned long start = millis();
  while (sent < len) {
    size_t chunk = len - sent;
    if (chunk > 64) chunk = 64;
    size_t n = s_vendor->write(data + sent, chunk);
    if (n > 0) {
      sent += n;
      start = millis();
    } else {
      if (!s_vendor->mounted() || (unsigned long)(millis() - start) >= timeoutMs) {
        return false;
      }
      tud_vendor_write_flush();
      delay(1);
    }
  }
  return true;
}

bool skeyWebUsbSendLine(const char* jsonStr, size_t len) {
  if (!jsonStr || !skeyWebUsbIsMounted()) return false;
  if (!writeChunkWithTimeout(reinterpret_cast<const uint8_t*>(jsonStr), len, 500)) return false;
  const uint8_t nl = '\n';
  if (!writeChunkWithTimeout(&nl, 1, 200)) return false;
  tud_vendor_write_flush();
  return true;
}

#else

bool skeyWebUsbInit(uint8_t, bool) { return false; }
void skeyWebUsbSetLandingEnabled(bool) {}
bool skeyWebUsbIsMounted() { return false; }
bool skeyWebUsbPollLine(char*, size_t) { return false; }
bool skeyWebUsbSendLine(const char*, size_t) { return false; }
void skeyWebUsbResetRx() {}

#endif // CONFIG_TINYUSB_ENABLED && CONFIG_TINYUSB_VENDOR_ENABLED
#endif // ARDUINO_ARCH_ESP32
