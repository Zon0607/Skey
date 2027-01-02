// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_FIDO_CTAPHID_H
#define SKEY_FIDO_CTAPHID_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace skey {
namespace fido {

// ============================================================
// CTAPHID 協定常數（CTAP2.1 §11.2.9）
// ============================================================
static constexpr size_t   CTAPHID_PACKET_SIZE    = 64;
static constexpr size_t   CTAPHID_INIT_DATA_LEN  = 57;
static constexpr size_t   CTAPHID_CONT_DATA_LEN  = 59;
static constexpr size_t   CTAPHID_MAX_PAYLOAD    = 2048;
static constexpr uint32_t CTAPHID_BROADCAST_CID  = 0xFFFFFFFFUL;
static constexpr uint32_t CTAPHID_TX_TIMEOUT_MS  = 500;

static constexpr uint8_t CTAPHID_PROTO_VERSION   = 2;
static constexpr uint8_t CTAPHID_DEV_VER_MAJOR   = 3;
static constexpr uint8_t CTAPHID_DEV_VER_MINOR   = 0;
static constexpr uint8_t CTAPHID_DEV_VER_BUILD   = 0;

// 指令代碼
static constexpr uint8_t CMD_PING      = 0x01;
static constexpr uint8_t CMD_MSG       = 0x03;
static constexpr uint8_t CMD_LOCK      = 0x04;
static constexpr uint8_t CMD_INIT      = 0x06;
static constexpr uint8_t CMD_WINK      = 0x08;
static constexpr uint8_t CMD_CBOR      = 0x10;
static constexpr uint8_t CMD_CANCEL    = 0x11;
static constexpr uint8_t CMD_KEEPALIVE = 0x3B;
static constexpr uint8_t CMD_ERROR     = 0x3F;

// KEEPALIVE 狀態碼
static constexpr uint8_t KEEPALIVE_PROCESSING = 0x01;
static constexpr uint8_t KEEPALIVE_UPNEEDED   = 0x02;

// Capability Flags（純 FIDO2，固定宣告 CAPFLAG_NMSG）
static constexpr uint8_t CAPFLAG_WINK = 0x01;
static constexpr uint8_t CAPFLAG_CBOR = 0x04;
static constexpr uint8_t CAPFLAG_NMSG = 0x08;

// 錯誤碼
static constexpr uint8_t ERR_INVALID_CMD     = 0x01;
static constexpr uint8_t ERR_INVALID_PAR     = 0x02;
static constexpr uint8_t ERR_INVALID_LEN     = 0x03;
static constexpr uint8_t ERR_INVALID_SEQ     = 0x04;
static constexpr uint8_t ERR_MSG_TIMEOUT     = 0x05;
static constexpr uint8_t ERR_CHANNEL_BUSY    = 0x06;
static constexpr uint8_t ERR_LOCK_REQUIRED   = 0x0A;
static constexpr uint8_t ERR_INVALID_CHANNEL = 0x0B;
static constexpr uint8_t ERR_OTHER           = 0x7F;

struct CtapHidCallbacks {
  bool     (*sendPacket)(const uint8_t pkt[CTAPHID_PACKET_SIZE], void* ctx) = nullptr;
  uint32_t (*rng32)(void* ctx) = nullptr;
  void     (*onWink)(void* ctx) = nullptr;
  void     (*onCancel)(void* ctx) = nullptr;
  bool     (*onCbor)(uint32_t cid, const uint8_t* req, size_t reqLen,
                     uint8_t* resp, size_t maxResp, size_t& outRespLen,
                     void* ctx) = nullptr;
  void*    ctx = nullptr;
};

class CtapHid {
public:
  explicit CtapHid(const CtapHidCallbacks& cb = CtapHidCallbacks{}) : cb_(cb) {
    resetRxState();
  }

  void setCallbacks(const CtapHidCallbacks& cb) { cb_ = cb; }

  void setBusy(bool busy) { busy_ = busy; }
  bool isBusy() const { return busy_; }

  bool isReceiving() const { return rxActive_; }
  uint32_t activeCid() const { return rxCid_; }
  uint32_t lockedCid() const { return lockedCid_; }

  void onPacket(const uint8_t pkt[CTAPHID_PACKET_SIZE], uint32_t nowMs) {
    if (!pkt) return;

    const uint32_t cid = readBe32(pkt);
    if (cid == 0) {
      sendError(cid, ERR_INVALID_CHANNEL);
      return;
    }

    const bool isInit = (pkt[4] & 0x80U) != 0;
    const uint8_t cmd = static_cast<uint8_t>(pkt[4] & 0x7FU);

    // 允許於任何狀態中止進行中的請求（不回傳封包）
    if (isInit && cmd == CMD_CANCEL) {
      if (cid == CTAPHID_BROADCAST_CID) {
        sendError(cid, ERR_INVALID_CHANNEL);
        return;
      }
      if (rxActive_ && cid == rxCid_) {
        resetRxState();
      }
      if (cb_.onCancel) cb_.onCancel(cb_.ctx);
      return;
    }

    // 互斥忙碌狀態（例如 Wi-Fi AP 開啟中）
    if (busy_) {
      if (rxActive_ && cid == rxCid_) {
        resetRxState();
      }
      sendError(cid, ERR_CHANNEL_BUSY);
      return;
    }

    // 檢查逾時的 Lock 狀態（溢位安全）
    expireLockIfNeeded(nowMs);
    if (lockedCid_ != 0 && cid != lockedCid_) {
      sendError(cid, ERR_CHANNEL_BUSY);
      return;
    }

    // 若目前正處於多封包接收狀態
    if (rxActive_) {
      if (cid != rxCid_) {
        sendError(cid, ERR_CHANNEL_BUSY);
        return;
      }
      if (isInit) {
        if (cmd == CMD_INIT) {
          // CTAP2.1 §11.2.9.1.3：同 channel 的 INIT 代表中止重同步
          resetRxState();
          // 繼續往下處理該 INIT 封包
        } else {
          resetRxState();
          sendError(cid, ERR_INVALID_SEQ);
          return;
        }
      } else {
        const uint8_t seq = pkt[4];
        if (seq != rxExpectedSeq_) {
          resetRxState();
          sendError(cid, ERR_INVALID_SEQ);
          return;
        }
        const size_t remaining = rxTotalLen_ - rxReceived_;
        const size_t toCopy = (remaining < CTAPHID_CONT_DATA_LEN)
                                  ? remaining
                                  : CTAPHID_CONT_DATA_LEN;
        memcpy(rxBuf_ + rxReceived_, pkt + 5, toCopy);
        rxReceived_ += toCopy;
        rxExpectedSeq_ = static_cast<uint8_t>(rxExpectedSeq_ + 1U);
        if (rxReceived_ >= rxTotalLen_) {
          const uint32_t doneCid = rxCid_;
          const uint8_t doneCmd = rxCmd_;
          const size_t doneLen = rxTotalLen_;
          dispatch(doneCid, doneCmd, rxBuf_, doneLen, nowMs);
          resetRxState();
        }
        return;
      }
    }

    // 非接收中收到續傳封包：依規範靜默丟棄
    if (!isInit) {
      return;
    }

    // 廣播頻道僅允許 INIT
    if (cid == CTAPHID_BROADCAST_CID && cmd != CMD_INIT) {
      sendError(cid, ERR_INVALID_CHANNEL);
      return;
    }

    const uint16_t bcnt = static_cast<uint16_t>(
        (static_cast<uint16_t>(pkt[5]) << 8) | static_cast<uint16_t>(pkt[6]));

    if (bcnt > CTAPHID_MAX_PAYLOAD) {
      sendError(cid, ERR_INVALID_LEN);
      return;
    }
    if (cmd == CMD_INIT && bcnt != 8U) {
      sendError(cid, ERR_INVALID_LEN);
      return;
    }

    if (bcnt <= CTAPHID_INIT_DATA_LEN) {
      if (bcnt > 0) {
        memcpy(rxBuf_, pkt + 7, bcnt);
      }
      dispatch(cid, cmd, rxBuf_, bcnt, nowMs);
      wipe(rxBuf_, bcnt);
    } else {
      rxActive_ = true;
      rxCid_ = cid;
      rxCmd_ = cmd;
      rxTotalLen_ = bcnt;
      rxReceived_ = CTAPHID_INIT_DATA_LEN;
      rxExpectedSeq_ = 0;
      rxStartMs_ = nowMs;
      memcpy(rxBuf_, pkt + 7, CTAPHID_INIT_DATA_LEN);
    }
  }

  void tick(uint32_t nowMs) {
    expireLockIfNeeded(nowMs);
    if (rxActive_ && static_cast<uint32_t>(nowMs - rxStartMs_) >= CTAPHID_TX_TIMEOUT_MS) {
      const uint32_t timedOutCid = rxCid_;
      resetRxState();
      sendError(timedOutCid, ERR_MSG_TIMEOUT);
    }
  }

  bool sendResponse(uint32_t cid, uint8_t cmd, const uint8_t* data, size_t len) {
    if (!cb_.sendPacket || len > CTAPHID_MAX_PAYLOAD) return false;
    if (len > 0 && !data) return false;

    uint8_t pkt[CTAPHID_PACKET_SIZE];
    memset(pkt, 0, sizeof(pkt));
    writeBe32(pkt, cid);
    pkt[4] = static_cast<uint8_t>(cmd | 0x80U);
    pkt[5] = static_cast<uint8_t>((len >> 8) & 0xFFU);
    pkt[6] = static_cast<uint8_t>(len & 0xFFU);

    size_t offset = (len < CTAPHID_INIT_DATA_LEN) ? len : CTAPHID_INIT_DATA_LEN;
    if (offset > 0) {
      memcpy(pkt + 7, data, offset);
    }
    if (!cb_.sendPacket(pkt, cb_.ctx)) {
      wipe(pkt, sizeof(pkt));
      return false;
    }

    uint8_t seq = 0;
    while (offset < len) {
      memset(pkt, 0, sizeof(pkt));
      writeBe32(pkt, cid);
      pkt[4] = seq++;
      const size_t remaining = len - offset;
      const size_t chunk = (remaining < CTAPHID_CONT_DATA_LEN)
                               ? remaining
                               : CTAPHID_CONT_DATA_LEN;
      memcpy(pkt + 5, data + offset, chunk);
      if (!cb_.sendPacket(pkt, cb_.ctx)) {
        wipe(pkt, sizeof(pkt));
        return false;
      }
      offset += chunk;
    }
    wipe(pkt, sizeof(pkt));
    return true;
  }

  bool sendError(uint32_t cid, uint8_t errCode) {
    return sendResponse(cid, CMD_ERROR, &errCode, 1);
  }

  bool sendKeepalive(uint32_t cid, uint8_t status) {
    return sendResponse(cid, CMD_KEEPALIVE, &status, 1);
  }

private:
  CtapHidCallbacks cb_;
  bool     busy_          = false;
  bool     rxActive_      = false;
  uint32_t rxCid_         = 0;
  uint8_t  rxCmd_         = 0;
  size_t   rxTotalLen_    = 0;
  size_t   rxReceived_    = 0;
  uint8_t  rxExpectedSeq_ = 0;
  uint32_t rxStartMs_     = 0;

  uint32_t lockedCid_     = 0;
  uint32_t lockUntilMs_   = 0;
  uint32_t nextFallbackCid_ = 1;

  uint8_t rxBuf_[CTAPHID_MAX_PAYLOAD]   = {0};
  uint8_t cborResp_[CTAPHID_MAX_PAYLOAD] = {0};

  static void wipe(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
      *p++ = 0;
    }
  }

  static uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
  }

  static void writeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
  }

  void expireLockIfNeeded(uint32_t nowMs) {
    if (lockedCid_ != 0 && static_cast<int32_t>(lockUntilMs_ - nowMs) <= 0) {
      lockedCid_ = 0;
      lockUntilMs_ = 0;
    }
  }

  void resetRxState() {
    rxActive_ = false;
    rxCid_ = 0;
    rxCmd_ = 0;
    rxTotalLen_ = 0;
    rxReceived_ = 0;
    rxExpectedSeq_ = 0;
    rxStartMs_ = 0;
    wipe(rxBuf_, sizeof(rxBuf_));
  }

  uint32_t allocateCid() {
    if (cb_.rng32) {
      for (int i = 0; i < 8; ++i) {
        uint32_t c = cb_.rng32(cb_.ctx);
        if (c != 0 && c != CTAPHID_BROADCAST_CID) return c;
      }
    }
    uint32_t c = nextFallbackCid_++;
    if (c == 0 || c == CTAPHID_BROADCAST_CID) {
      nextFallbackCid_ = 2;
      c = 1;
    }
    return c;
  }

  void dispatch(uint32_t cid, uint8_t cmd, const uint8_t* data, size_t len, uint32_t nowMs) {
    switch (cmd) {
      case CMD_INIT: {
        if (len != 8U) {
          sendError(cid, ERR_INVALID_LEN);
          return;
        }
        const uint32_t assignedCid = (cid == CTAPHID_BROADCAST_CID) ? allocateCid() : cid;
        uint8_t caps = CAPFLAG_WINK | CAPFLAG_NMSG;
        if (cb_.onCbor) caps |= CAPFLAG_CBOR;

        uint8_t resp[17] = {0};
        memcpy(resp, data, 8);
        writeBe32(resp + 8, assignedCid);
        resp[12] = CTAPHID_PROTO_VERSION;
        resp[13] = CTAPHID_DEV_VER_MAJOR;
        resp[14] = CTAPHID_DEV_VER_MINOR;
        resp[15] = CTAPHID_DEV_VER_BUILD;
        resp[16] = caps;
        // CTAP2.1: 回應封包的 CID 必須與請求封包的 CID 一致（廣播請求則回在廣播 CID）
        sendResponse(cid, CMD_INIT, resp, sizeof(resp));
        return;
      }

      case CMD_PING:
        sendResponse(cid, CMD_PING, data, len);
        return;

      case CMD_WINK:
        if (len != 0) {
          sendError(cid, ERR_INVALID_LEN);
          return;
        }
        if (cb_.onWink) cb_.onWink(cb_.ctx);
        sendResponse(cid, CMD_WINK, nullptr, 0);
        return;

      case CMD_LOCK: {
        if (len != 1U) {
          sendError(cid, ERR_INVALID_LEN);
          return;
        }
        const uint8_t sec = data[0];
        if (sec > 10U) {
          sendError(cid, ERR_INVALID_PAR);
          return;
        }
        if (sec == 0) {
          lockedCid_ = 0;
          lockUntilMs_ = 0;
        } else {
          lockedCid_ = cid;
          lockUntilMs_ = nowMs + static_cast<uint32_t>(sec) * 1000UL;
        }
        sendResponse(cid, CMD_LOCK, nullptr, 0);
        return;
      }

      case CMD_CBOR: {
        if (!cb_.onCbor) {
          sendError(cid, ERR_INVALID_CMD);
          return;
        }
        size_t respLen = 0;
        bool ok = cb_.onCbor(cid, data, len, cborResp_, sizeof(cborResp_), respLen, cb_.ctx);
        if (!ok || respLen > sizeof(cborResp_)) {
          wipe(cborResp_, sizeof(cborResp_));
          sendError(cid, ERR_OTHER);
          return;
        }
        sendResponse(cid, CMD_CBOR, cborResp_, respLen);
        wipe(cborResp_, sizeof(cborResp_));
        return;
      }

      case CMD_MSG:
      default:
        sendError(cid, ERR_INVALID_CMD);
        return;
    }
  }
};

} // namespace fido
} // namespace skey

#endif // SKEY_FIDO_CTAPHID_H
