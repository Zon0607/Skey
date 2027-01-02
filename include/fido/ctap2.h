// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_FIDO_CTAP2_H
#define SKEY_FIDO_CTAP2_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fido/cbor.h"
#include "fido/fido_crypto.h"
#include "skey_core.h"

namespace skey {
namespace fido {

// ============================================================
// CTAP2.1 常數與狀態碼
// ============================================================
static constexpr uint8_t CTAP2_CMD_MAKE_CREDENTIAL    = 0x01;
static constexpr uint8_t CTAP2_CMD_GET_ASSERTION      = 0x02;
static constexpr uint8_t CTAP2_CMD_GET_INFO           = 0x04;
static constexpr uint8_t CTAP2_CMD_CLIENT_PIN         = 0x06;
static constexpr uint8_t CTAP2_CMD_RESET              = 0x07;
static constexpr uint8_t CTAP2_CMD_GET_NEXT_ASSERTION = 0x08;
static constexpr uint8_t CTAP2_CMD_CRED_MGMT          = 0x0A;
static constexpr uint8_t CTAP2_CMD_SELECTION          = 0x0B;

static constexpr uint8_t CTAP2_OK                        = 0x00;
static constexpr uint8_t CTAP2_ERR_INVALID_COMMAND       = 0x01;
static constexpr uint8_t CTAP2_ERR_INVALID_PARAMETER     = 0x02;
static constexpr uint8_t CTAP2_ERR_INVALID_LENGTH        = 0x03;
static constexpr uint8_t CTAP2_ERR_INVALID_CBOR          = 0x12;
static constexpr uint8_t CTAP2_ERR_MISSING_PARAMETER     = 0x14;
static constexpr uint8_t CTAP2_ERR_CREDENTIAL_EXCLUDED   = 0x19;
static constexpr uint8_t CTAP2_ERR_UNSUPPORTED_ALGORITHM = 0x26;
static constexpr uint8_t CTAP2_ERR_OPERATION_DENIED      = 0x27;
static constexpr uint8_t CTAP2_ERR_KEY_STORE_FULL        = 0x28;
static constexpr uint8_t CTAP2_ERR_UNSUPPORTED_OPTION    = 0x2B;
static constexpr uint8_t CTAP2_ERR_INVALID_OPTION        = 0x2C;
static constexpr uint8_t CTAP2_ERR_KEEPALIVE_CANCEL      = 0x2D;
static constexpr uint8_t CTAP2_ERR_NO_CREDENTIALS        = 0x2E;
static constexpr uint8_t CTAP2_ERR_NOT_ALLOWED           = 0x30;
static constexpr uint8_t CTAP2_ERR_PIN_INVALID           = 0x31;
static constexpr uint8_t CTAP2_ERR_PIN_BLOCKED           = 0x32;
static constexpr uint8_t CTAP2_ERR_PIN_AUTH_INVALID      = 0x33;
static constexpr uint8_t CTAP2_ERR_PIN_AUTH_BLOCKED      = 0x34;
static constexpr uint8_t CTAP2_ERR_PIN_NOT_SET           = 0x35;
static constexpr uint8_t CTAP2_ERR_PIN_REQUIRED          = 0x36;
static constexpr uint8_t CTAP2_ERR_PIN_POLICY_VIOLATION  = 0x37;
static constexpr uint8_t CTAP2_ERR_PIN_TOKEN_EXPIRED     = 0x38;
static constexpr uint8_t CTAP2_ERR_REQUEST_TOO_LARGE       = 0x39;
static constexpr uint8_t CTAP2_ERR_UNAUTHORIZED_PERMISSION = 0x40;
static constexpr uint8_t CTAP2_ERR_OTHER                 = 0x7F;

// ClientPIN subcommands
static constexpr uint8_t PIN_CMD_GET_RETRIES          = 0x01;
static constexpr uint8_t PIN_CMD_GET_KEY_AGREEMENT    = 0x02;
static constexpr uint8_t PIN_CMD_SET_PIN              = 0x03;
static constexpr uint8_t PIN_CMD_CHANGE_PIN           = 0x04;
static constexpr uint8_t PIN_CMD_GET_PIN_TOKEN        = 0x05;
static constexpr uint8_t PIN_CMD_GET_TOKEN_WITH_PERMS = 0x09;

// CredentialManagement subcommands (CTAP2.1 §6.8)
static constexpr uint8_t CM_CMD_GET_CREDS_METADATA    = 0x01;
static constexpr uint8_t CM_CMD_ENUMERATE_RPS_BEGIN   = 0x02;
static constexpr uint8_t CM_CMD_ENUMERATE_RPS_NEXT    = 0x03;
static constexpr uint8_t CM_CMD_ENUMERATE_CREDS_BEGIN = 0x04;
static constexpr uint8_t CM_CMD_ENUMERATE_CREDS_NEXT  = 0x05;
static constexpr uint8_t CM_CMD_DELETE_CREDENTIAL     = 0x06;
static constexpr uint8_t CM_CMD_UPDATE_USER_INFO      = 0x07;

// pinUvAuthToken permissions
static constexpr uint8_t PERM_MC   = 0x01;
static constexpr uint8_t PERM_GA   = 0x02;
static constexpr uint8_t PERM_CM   = 0x04;
static constexpr uint8_t PERM_ACFG = 0x10;

static constexpr int64_t COSE_ALG_ES256       = -7;
static constexpr int64_t COSE_ALG_ECDH_HKDF   = -25;

static constexpr uint8_t  PIN_MAX_RETRIES     = 8;
static constexpr uint8_t  PIN_PWR_MAX_RETRIES = 3;
static constexpr uint32_t PIN_TOKEN_INITIAL_USE_MS = 30000UL;
static constexpr uint32_t PIN_TOKEN_TTL_MS         = 300000UL;
static constexpr uint32_t RESET_WINDOW_MS     = 10000UL;
static constexpr uint32_t NEXT_ASSERT_TTL_MS  = 30000UL;
static constexpr uint32_t CM_ENUM_TTL_MS      = 30000UL;

// Stateless Credential ID：Ver(1B) || Nonce(12B) || CT(36B) || Tag(16B) = 65B
static constexpr uint8_t STATELESS_CRED_VER    = 0x01;
static constexpr size_t  STATELESS_PT_LEN      = 36;
static constexpr size_t  STATELESS_CRED_ID_LEN = 1 + 12 + STATELESS_PT_LEN + 16; // 65

static constexpr size_t   FIDO_MAX_CRED_LIST   = 64;
static constexpr size_t   FIDO_MAX_RP_ID_LEN   = 255;
static constexpr size_t   FIDO_MAX_USER_ID_LEN = 64;
static constexpr size_t   FIDO_RK_CRED_ID_LEN  = 32;
static constexpr size_t   FIDO_MAX_PENDING_GA  = 64;
static constexpr size_t   FIDO_MAX_CM_SLOTS    = 64;
static constexpr uint32_t FIDO_UP_TIMEOUT_MS   = 30000;

// SKey Pro v3 專屬 16-byte AAGUID（"SKeyPro3\x80\x01FIDO2\x00"）
static constexpr uint8_t kSkeyAaguid[16] = {
    0x53, 0x4B, 0x65, 0x79, 0x50, 0x72, 0x6F, 0x33,
    0x80, 0x01, 0x46, 0x49, 0x44, 0x4F, 0x32, 0x00
};

// ============================================================
// 外部介面（儲存、備份策略、Resident Key 與 OLED 使用者確認）
// ============================================================
enum class BackupPolicy : uint8_t {
  HARDWARE_BOUND  = 0, // 預設：純硬體綁定不可匯出，嚴格遞增 signCount
  EXPORTABLE_SEED = 1, // 選用：可匯出種子模式，固定 signCount = 0
};

struct ResidentKeyRecord {
  uint8_t rpIdHash[32]        = {0};
  uint8_t credId[32]          = {0};
  uint8_t privKey[32]         = {0};
  uint8_t userId[64]                      = {0};
  uint8_t userIdLen                       = 0;
  char    rpId[FIDO_MAX_RP_ID_LEN + 1]    = {0};
  char    userName[65]                    = {0};
  char    userDisplayName[65] = {0};
  uint8_t credProtect         = 1;
  bool    hmacSecret          = false;

  void wipeSecrets() {
    skey::secureZero(privKey, sizeof(privKey));
  }
};

struct IFidoStore {
  virtual ~IFidoStore() = default;
  virtual bool getMasterSecret(uint8_t out[32]) = 0;
  virtual bool nextSignCount(uint32_t& outCount) = 0;
  virtual BackupPolicy getBackupPolicy() const { return BackupPolicy::HARDWARE_BOUND; }

  // ClientPIN 持久化狀態
  virtual bool hasPin() const = 0;
  virtual bool getPinHashRecord(uint8_t outHash[32]) const = 0;
  virtual bool setPinHashRecord(const uint8_t hash[32], uint8_t retries) = 0;
  virtual uint8_t getPinRetries() const = 0;
  virtual bool setPinRetries(uint8_t retries) = 0;

  // Discoverable Credentials (Resident Keys)
  virtual size_t residentKeyCount() const = 0;
  virtual size_t maxResidentKeys() const = 0;
  virtual bool putResidentKey(const ResidentKeyRecord& rec) = 0;
  virtual bool findResidentKeyByCredId(const uint8_t rpIdHash[32],
                                       const uint8_t* credId, size_t credIdLen,
                                       ResidentKeyRecord& outRec) = 0;
  virtual size_t findResidentKeysByRp(const uint8_t rpIdHash[32],
                                      ResidentKeyRecord* outList, size_t maxOut) = 0;
  virtual bool getResidentKeyAtSlot(size_t slot, ResidentKeyRecord& outRec) = 0;
  virtual bool deleteResidentKeyByCredId(const uint8_t* credId, size_t credIdLen) = 0;
  virtual bool updateResidentKeyUser(const uint8_t* credId, size_t credIdLen,
                                     const uint8_t* userId, uint8_t userIdLen,
                                     const char* userName, const char* userDisp) = 0;

  // authenticatorReset：僅清除 FIDO2 命名空間，絕不刪除密碼／TOTP Vault
  virtual bool resetAll() = 0;
};

enum class UpOp : uint8_t {
  REGISTER = 1,
  SIGN_IN  = 2,
  SELECT   = 3,
  RESET    = 4,
};

enum class UpResult : uint8_t {
  APPROVED  = 0,
  DENIED    = 1,
  TIMEOUT   = 2,
  CANCELLED = 3,
};

struct IFidoUserPrompt {
  virtual ~IFidoUserPrompt() = default;
  virtual UpResult requestUserPresence(uint32_t cid, UpOp op,
                                       const char* rpId, const char* userName,
                                       uint32_t timeoutMs) = 0;
};

// ============================================================
// CTAP2.1 核心引擎（M1–M3：完整 Passkey、ClientPIN v1/v2、RK、Reset）
// ============================================================
class Ctap2Engine {
public:
  Ctap2Engine(IFidoCrypto& crypto, IFidoStore& store, IFidoUserPrompt& prompt)
      : crypto_(crypto), store_(store), prompt_(prompt) {}

  ~Ctap2Engine() {
    clearPinToken();
    clearPendingAssertions();
    clearCredMgmtState();
    skey::secureZero(ecdhPriv_, sizeof(ecdhPriv_));
  }

  bool handleCbor(uint32_t cid, const uint8_t* req, size_t reqLen,
                  uint8_t* resp, size_t maxResp, size_t& outRespLen,
                  uint32_t nowMs = 0) {
    outRespLen = 0;
    tick(nowMs);
    if (!resp || maxResp < 1) return false;
    if (!req || reqLen < 1) {
      clearPendingAssertions();
      clearCredMgmtState();
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_COMMAND);
    }

    const uint8_t cmd = req[0];
    const uint8_t* body = req + 1;
    const size_t bodyLen = reqLen - 1;

    // CTAP2.1 §6.3：任何非 GetNextAssertion 指令都會立即清除暫存的後續憑證
    if (cmd != CTAP2_CMD_GET_NEXT_ASSERTION) {
      clearPendingAssertions();
    }
    if (cmd != CTAP2_CMD_CRED_MGMT) {
      clearCredMgmtState();
    }
    if (locked_ && cmd != CTAP2_CMD_GET_INFO && cmd != CTAP2_CMD_CLIENT_PIN) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
    }

    switch (cmd) {
      case CTAP2_CMD_GET_INFO:
        return handleGetInfo(resp, maxResp, outRespLen);

      case CTAP2_CMD_SELECTION:
        return handleSelection(cid, resp, outRespLen);

      case CTAP2_CMD_CLIENT_PIN:
        return handleClientPin(body, bodyLen, resp, maxResp, outRespLen, nowMs);

      case CTAP2_CMD_MAKE_CREDENTIAL:
        return handleMakeCredential(cid, body, bodyLen, resp, maxResp, outRespLen, nowMs);

      case CTAP2_CMD_GET_ASSERTION:
        return handleGetAssertion(cid, body, bodyLen, resp, maxResp, outRespLen, nowMs);

      case CTAP2_CMD_GET_NEXT_ASSERTION:
        return handleGetNextAssertion(cid, resp, maxResp, outRespLen, nowMs);

      case CTAP2_CMD_CRED_MGMT:
        return handleCredMgmt(cid, body, bodyLen, resp, maxResp, outRespLen, nowMs);

      case CTAP2_CMD_RESET:
        return handleReset(cid, resp, outRespLen, nowMs);

      default:
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_COMMAND);
    }
  }

  // 追蹤開機後 10 秒 Reset 視窗（防止 millis() 49.7 天回捲後重新開啟 Reset）
  // 並主動清除已逾期的 pinToken / GetNextAssertion 暫存（防 RAM 殘留與 24.85 天號誌回捲誤判）
  void tick(uint32_t nowMs) {
    if (nowMs > RESET_WINDOW_MS) resetWindowClosed_ = true;
    if (pinTokenValid_ && isPinTokenExpired(nowMs)) {
      clearPinToken();
    }
    if (pendingCount_ > 0 && static_cast<int32_t>(pendingExpiry_ - nowMs) <= 0) {
      clearPendingAssertions();
    }
    if ((cmRpCount_ > 0 || cmCredCount_ > 0) &&
        static_cast<int32_t>(cmExpiry_ - nowMs) <= 0) {
      clearCredMgmtState();
    }
  }

  // 清除待續傳的 GetNextAssertion 與 CredentialManagement 列舉快取（不重置重試鎖定）
  void clearSessionCaches() {
    clearPendingAssertions();
    clearCredMgmtState();
  }

  // 清除 ECDH、pinToken 與續傳快取（供 FIDO 還原後使用，不重新開啟 Reset 視窗）
  void clearAuthAndSessionCaches() {
    rotateEcdhKey();
    clearPinToken();
    clearPendingAssertions();
    clearCredMgmtState();
  }

  // 鎖定狀態（未初始化或裝置鎖定／待清除時僅允許 GetInfo 與唯讀 ClientPIN）
  void setLocked(bool locked) {
    locked_ = locked;
    if (locked) {
      clearPinToken();
      clearPendingAssertions();
      clearCredMgmtState();
    }
  }

  // 模擬重插 USB / 斷電後清除 RAM 狀態
  void onPowerCycle() {
    pinPowerCycleRetries_ = PIN_PWR_MAX_RETRIES;
    resetWindowClosed_ = false;
    rotateEcdhKey();
    clearPinToken();
    clearPendingAssertions();
    clearCredMgmtState();
  }

private:
  struct Span {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
  };

  struct SharedKeys {
    uint8_t proto = 0;
    uint8_t hmacKey[32] = {0};
    uint8_t aesKey[32] = {0};
    void wipe() {
      skey::secureZero(hmacKey, sizeof(hmacKey));
      skey::secureZero(aesKey, sizeof(aesKey));
    }
  };

  IFidoCrypto&     crypto_;
  IFidoStore&      store_;
  IFidoUserPrompt& prompt_;

  // Ephemeral ECDH keypair (regenerated per boot / Reset / wrong PIN)
  bool    ecdhReady_    = false;
  uint8_t ecdhPriv_[32] = {0};
  uint8_t ecdhPubX_[32] = {0};
  uint8_t ecdhPubY_[32] = {0};

  // ClientPIN session state (RAM only)
  bool     locked_               = false;
  bool     resetWindowClosed_    = false;
  uint8_t  pinPowerCycleRetries_ = PIN_PWR_MAX_RETRIES;
  bool     pinTokenValid_        = false;
  uint8_t  pinToken_[32]         = {0};
  uint8_t  pinTokenProto_        = 2;
  uint8_t  pinTokenPerms_        = 0;
  bool     pinTokenHasRp_           = false;
  uint8_t  pinTokenRpHash_[32]      = {0};
  bool     pinTokenInUse_           = false;
  uint32_t pinTokenInitialExpiryMs_ = 0;
  uint32_t pinTokenExpiryMs_        = 0;

  // GetNextAssertion queue (stores credIds only — no private keys kept in RAM)
  uint8_t          pendingRpIdHash_[32] = {0};
  uint8_t          pendingCredIds_[FIDO_MAX_PENDING_GA][STATELESS_CRED_ID_LEN] = {{0}};
  uint8_t          pendingCredLens_[FIDO_MAX_PENDING_GA] = {0};
  size_t           pendingCount_   = 0;
  size_t           pendingIdx_     = 0;
  uint8_t          pendingCdh_[32] = {0};
  uint8_t          pendingFlags_   = 0;
  uint32_t         pendingSignCnt_ = 0;
  uint32_t         pendingExpiry_  = 0;
  uint32_t         pendingCid_     = 0;

  // CredentialManagement enumeration state (RAM only, < 160B)
  uint8_t  cmRpSlots_[FIDO_MAX_CM_SLOTS]   = {0};
  size_t   cmRpCount_                      = 0;
  size_t   cmRpIdx_                        = 0;
  uint8_t  cmCredSlots_[FIDO_MAX_CM_SLOTS] = {0};
  size_t   cmCredCount_                    = 0;
  size_t   cmCredIdx_                      = 0;
  uint32_t cmCid_                          = 0;
  uint32_t cmExpiry_                       = 0;

  static bool isCanonIntAfter(int64_t prev, int64_t cur) {
    if (prev >= 0 && cur >= 0) return cur > prev;
    if (prev >= 0 && cur < 0)  return true;
    if (prev < 0 && cur >= 0)  return false;
    return cur < prev; // major 1: -1 (0x20) < -2 (0x21) < -3 (0x22)
  }

  static bool recordUniqueTextKey(Span* seen, size_t& count, size_t cap,
                                  const char* k, size_t kl) {
    for (size_t i = 0; i < count; ++i) {
      if (seen[i].len == kl && (kl == 0 || memcmp(seen[i].ptr, k, kl) == 0)) {
        return false;
      }
    }
    if (count >= cap) return false;
    seen[count].ptr = reinterpret_cast<const uint8_t*>(k);
    seen[count].len = kl;
    ++count;
    return true;
  }

  static bool writeStatus(uint8_t* resp, size_t& outLen, uint8_t code) {
    resp[0] = code;
    outLen = 1;
    return true;
  }

  static void writeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
  }

  static void copyTruncated(char* dst, size_t dstSize, const char* src, size_t srcLen) {
    if (!dst || dstSize == 0) return;
    size_t n = (srcLen < dstSize - 1) ? srcLen : (dstSize - 1);
    if (src && n > 0) {
      if (srcLen >= dstSize) {
        while (n > 0 && (static_cast<uint8_t>(src[n]) & 0xC0U) == 0x80U) {
          --n;
        }
      }
      memcpy(dst, src, n);
    }
    dst[n] = '\0';
  }

  static void copyTailTruncated(char* dst, size_t dstSize, const char* src, size_t srcLen) {
    if (!dst || dstSize == 0) return;
    if (!src || srcLen == 0) { dst[0] = '\0'; return; }
    if (srcLen < dstSize) {
      memcpy(dst, src, srcLen);
      dst[srcLen] = '\0';
      return;
    }
    if (dstSize <= 3) { dst[0] = '\0'; return; }
    size_t tailMax = dstSize - 3; // ".." + tail + '\0'
    size_t start = srcLen - tailMax;
    while (start < srcLen && (static_cast<uint8_t>(src[start]) & 0xC0U) == 0x80U) {
      ++start;
    }
    dst[0] = '.';
    dst[1] = '.';
    size_t tailLen = srcLen - start;
    if (tailLen > 0) memcpy(dst + 2, src + start, tailLen);
    dst[2 + tailLen] = '\0';
  }

  static bool isValidRpId(const char* s, size_t len) {
    if (!s || len == 0 || len > FIDO_MAX_RP_ID_LEN) return false;
    for (size_t i = 0; i < len; ++i) {
      unsigned char c = static_cast<unsigned char>(s[i]);
      if (c <= 0x20U || c > 0x7EU) return false;
    }
    return true;
  }

  static bool hasNoControlChars(const char* s, size_t len) {
    if (len == 0) return true;
    if (!s) return false;
    for (size_t i = 0; i < len; ++i) {
      unsigned char c = static_cast<unsigned char>(s[i]);
      if (c < 0x20U || c == 0x7FU) return false;
    }
    return true;
  }

  static uint8_t mapUpError(UpResult r) {
    return (r == UpResult::CANCELLED) ? CTAP2_ERR_KEEPALIVE_CANCEL
                                      : CTAP2_ERR_OPERATION_DENIED;
  }

  void clearPinToken() {
    pinTokenValid_ = false;
    pinTokenPerms_ = 0;
    pinTokenHasRp_ = false;
    pinTokenInUse_ = false;
    pinTokenInitialExpiryMs_ = 0;
    pinTokenExpiryMs_ = 0;
    skey::secureZero(pinToken_, sizeof(pinToken_));
    skey::secureZero(pinTokenRpHash_, sizeof(pinTokenRpHash_));
    clearCredMgmtState();
  }

  bool isPinTokenExpired(uint32_t nowMs) const {
    if (!pinTokenValid_) return true;
    if (!pinTokenInUse_ && static_cast<int32_t>(pinTokenInitialExpiryMs_ - nowMs) <= 0) {
      return true;
    }
    return static_cast<int32_t>(pinTokenExpiryMs_ - nowMs) <= 0;
  }

  void consumeUpPermissions() {
    if (!pinTokenValid_) return;
    pinTokenPerms_ &= static_cast<uint8_t>(~(PERM_MC | PERM_GA));
    if (pinTokenPerms_ == 0) {
      clearPinToken();
    }
  }

  void clearPendingAssertions() {
    skey::secureZero(pendingRpIdHash_, sizeof(pendingRpIdHash_));
    skey::secureZero(pendingCredIds_, sizeof(pendingCredIds_));
    skey::secureZero(pendingCredLens_, sizeof(pendingCredLens_));
    pendingCount_ = 0;
    pendingIdx_ = 0;
    pendingFlags_ = 0;
    pendingSignCnt_ = 0;
    pendingExpiry_ = 0;
    pendingCid_ = 0;
    skey::secureZero(pendingCdh_, sizeof(pendingCdh_));
  }

  void clearCredMgmtState() {
    cmRpCount_ = 0;
    cmRpIdx_ = 0;
    cmCredCount_ = 0;
    cmCredIdx_ = 0;
    cmCid_ = 0;
    cmExpiry_ = 0;
    memset(cmRpSlots_, 0, sizeof(cmRpSlots_));
    memset(cmCredSlots_, 0, sizeof(cmCredSlots_));
  }

  void rotateEcdhKey() {
    ecdhReady_ = false;
    skey::secureZero(ecdhPriv_, sizeof(ecdhPriv_));
    skey::secureZero(ecdhPubX_, sizeof(ecdhPubX_));
    skey::secureZero(ecdhPubY_, sizeof(ecdhPubY_));
  }

  bool ensureEcdhKey() {
    if (ecdhReady_) return true;
    ecdhReady_ = crypto_.p256GenerateKeyPair(ecdhPriv_, ecdhPubX_, ecdhPubY_);
    return ecdhReady_;
  }

  bool deriveSubKey(const char* infoStr, uint8_t outKey[32]) {
    uint8_t master[32] = {0};
    bool ok = store_.getMasterSecret(master);
    if (ok) {
      ok = crypto_.hkdfSha256(master, sizeof(master),
                              reinterpret_cast<const uint8_t*>(infoStr), strlen(infoStr),
                              outKey, 32);
    }
    skey::secureZero(master, sizeof(master));
    return ok;
  }

  bool deriveWrapKey(uint8_t outKey[32]) { return deriveSubKey("SKeyFIDO-CredWrap-v1", outKey); }
  bool derivePinPepper(uint8_t outKey[32]) { return deriveSubKey("SKeyFIDO-PIN-v1", outKey); }
  bool deriveHmacSecretRoot(uint8_t outKey[32]) { return deriveSubKey("SKeyFIDO-HmacSecret-v1", outKey); }

  bool deriveSharedSecret(uint8_t proto, const uint8_t peerX[32], const uint8_t peerY[32],
                          SharedKeys& outKeys) {
    if ((proto != 1 && proto != 2) || !ensureEcdhKey()) return false;
    uint8_t z[32] = {0};
    bool ok = crypto_.p256EcdhSharedSecret(ecdhPriv_, peerX, peerY, z);
    if (!ok) {
      skey::secureZero(z, sizeof(z));
      return false;
    }
    outKeys.proto = proto;
    if (proto == 1) {
      uint8_t h[32] = {0};
      ok = crypto_.sha256(z, sizeof(z), h);
      memcpy(outKeys.hmacKey, h, 32);
      memcpy(outKeys.aesKey, h, 32);
      skey::secureZero(h, sizeof(h));
    } else {
      static const char kHmacInfo[] = "CTAP2 HMAC key";
      static const char kAesInfo[]  = "CTAP2 AES key";
      ok = crypto_.hkdfSha256(z, sizeof(z),
                              reinterpret_cast<const uint8_t*>(kHmacInfo), sizeof(kHmacInfo) - 1,
                              outKeys.hmacKey, 32) &&
           crypto_.hkdfSha256(z, sizeof(z),
                              reinterpret_cast<const uint8_t*>(kAesInfo), sizeof(kAesInfo) - 1,
                              outKeys.aesKey, 32);
    }
    skey::secureZero(z, sizeof(z));
    if (!ok) outKeys.wipe();
    return ok;
  }

  bool authMac(uint8_t proto, const uint8_t key[32],
               const uint8_t* msg, size_t msgLen,
               uint8_t* outMac, size_t& outMacLen) {
    uint8_t full[32] = {0};
    if (!crypto_.hmacSha256(key, 32, msg, msgLen, full)) return false;
    outMacLen = (proto == 1) ? 16U : 32U;
    memcpy(outMac, full, outMacLen);
    skey::secureZero(full, sizeof(full));
    return true;
  }

  bool verifyMac(uint8_t proto, const uint8_t key[32],
                 const uint8_t* msg, size_t msgLen,
                 const uint8_t* param, size_t paramLen) {
    const size_t expectedLen = (proto == 1) ? 16U : 32U;
    if (!param || paramLen != expectedLen) return false;
    uint8_t calc[32] = {0};
    size_t calcLen = 0;
    if (!authMac(proto, key, msg, msgLen, calc, calcLen) || calcLen != expectedLen) {
      skey::secureZero(calc, sizeof(calc));
      return false;
    }
    bool ok = skey::ctEqual(calc, param, expectedLen);
    skey::secureZero(calc, sizeof(calc));
    return ok;
  }

  bool encryptPinData(const SharedKeys& keys, const uint8_t* pt, size_t ptLen,
                      uint8_t* outBuf, size_t maxOut, size_t& outLen) {
    if (ptLen == 0 || (ptLen % 16U) != 0) return false;
    if (keys.proto == 1) {
      if (maxOut < ptLen) return false;
      uint8_t zeroIv[16] = {0};
      outLen = ptLen;
      return crypto_.aes256CbcEncryptNoPad(keys.aesKey, zeroIv, pt, ptLen, outBuf);
    }
    if (maxOut < ptLen + 16U) return false;
    if (!crypto_.randomBytes(outBuf, 16)) return false;
    outLen = ptLen + 16U;
    return crypto_.aes256CbcEncryptNoPad(keys.aesKey, outBuf, pt, ptLen, outBuf + 16);
  }

  bool decryptPinData(const SharedKeys& keys, const uint8_t* enc, size_t encLen,
                      uint8_t* outPt, size_t maxOut, size_t& outPtLen) {
    if (!enc || (encLen % 16U) != 0) return false;
    if (keys.proto == 1) {
      if (encLen < 16 || encLen > maxOut) return false;
      uint8_t zeroIv[16] = {0};
      outPtLen = encLen;
      return crypto_.aes256CbcDecryptNoPad(keys.aesKey, zeroIv, enc, encLen, outPt);
    }
    if (encLen < 32 || (encLen - 16) > maxOut) return false;
    outPtLen = encLen - 16;
    return crypto_.aes256CbcDecryptNoPad(keys.aesKey, enc, enc + 16, outPtLen, outPt);
  }

  // 驗證並去除 tail 0x00：UTF-8 合法、<= 63 bytes、>= 4 code points
  static bool extractValidNewPin(const uint8_t* padded, size_t paddedLen,
                                 const uint8_t*& outPin, size_t& outLen) {
    outPin = padded;
    outLen = 0;
    size_t len = 0;
    while (len < paddedLen && padded[len] != 0x00) ++len;
    for (size_t i = len; i < paddedLen; ++i) {
      if (padded[i] != 0x00) return false; // 中間不可夾帶 NUL
    }
    if (len == 0 || len > 63 || !skey::isValidUtf8Plaintext(padded, len)) return false;
    size_t codePoints = 0;
    for (size_t i = 0; i < len; ++i) {
      if ((padded[i] & 0xC0U) != 0x80U) ++codePoints;
    }
    if (codePoints < 4) return false;
    outLen = len;
    return true;
  }

  bool computePinRecord(const uint8_t* pinHash16, uint8_t outRecord[32]) {
    uint8_t pepper[32] = {0};
    bool ok = derivePinPepper(pepper) &&
              crypto_.hmacSha256(pepper, sizeof(pepper), pinHash16, 16, outRecord);
    skey::secureZero(pepper, sizeof(pepper));
    return ok;
  }

  bool checkPinHash16(const uint8_t pinHash16[16]) {
    uint8_t stored[32] = {0};
    uint8_t calc[32] = {0};
    bool ok = store_.getPinHashRecord(stored) &&
              computePinRecord(pinHash16, calc) &&
              skey::ctEqual(stored, calc, 32);
    skey::secureZero(stored, sizeof(stored));
    skey::secureZero(calc, sizeof(calc));
    return ok;
  }

  uint8_t verifyPinUvToken(uint64_t proto, const uint8_t* param, size_t paramLen,
                           const uint8_t* clientDataHash, uint8_t neededPerm,
                           const uint8_t rpIdHash[32], uint32_t nowMs) {
    if (proto != 1 && proto != 2) return CTAP2_ERR_PIN_AUTH_INVALID;
    if (!pinTokenValid_) return CTAP2_ERR_PIN_TOKEN_EXPIRED;
    if (isPinTokenExpired(nowMs)) {
      clearPinToken();
      return CTAP2_ERR_PIN_TOKEN_EXPIRED;
    }
    if (proto != pinTokenProto_) return CTAP2_ERR_PIN_AUTH_INVALID;
    if ((pinTokenPerms_ & neededPerm) == 0) return CTAP2_ERR_PIN_AUTH_INVALID;
    if (pinTokenHasRp_ && !skey::ctEqual(pinTokenRpHash_, rpIdHash, 32)) {
      return CTAP2_ERR_PIN_AUTH_INVALID;
    }
    if (!verifyMac(proto, pinToken_, clientDataHash, 32, param, paramLen)) {
      return CTAP2_ERR_PIN_AUTH_INVALID;
    }
    pinTokenInUse_ = true;
    if (!pinTokenHasRp_) {
      memcpy(pinTokenRpHash_, rpIdHash, 32);
      pinTokenHasRp_ = true;
    }
    return CTAP2_OK;
  }

  static bool parseCoseP256Key(CborReader& r, uint8_t outX[32], uint8_t outY[32]) {
    size_t mLen = 0;
    if (!r.readMapHeader(mLen)) return false;
    bool gotX = false, gotY = false;
    int64_t kty = 0, crv = 0;
    bool haveKey = false;
    int64_t prevKey = 0;
    for (size_t i = 0; i < mLen; ++i) {
      int64_t key = 0;
      if (!r.readInt(key)) return false;
      if (haveKey && !isCanonIntAfter(prevKey, key)) return false;
      haveKey = true; prevKey = key;
      if (key == 1) {
        if (!r.readInt(kty)) return false;
      } else if (key == -1) {
        if (!r.readInt(crv)) return false;
      } else if (key == -2) {
        const uint8_t* p = nullptr; size_t l = 0;
        if (!r.readBytes(p, l) || l != 32) return false;
        memcpy(outX, p, 32);
        gotX = true;
      } else if (key == -3) {
        const uint8_t* p = nullptr; size_t l = 0;
        if (!r.readBytes(p, l) || l != 32) return false;
        memcpy(outY, p, 32);
        gotY = true;
      } else {
        if (!r.skipValue()) return false;
      }
    }
    return (kty == 2 && crv == 1 && gotX && gotY);
  }

  static bool writeCoseKeyP256(CborWriter& cw, int64_t alg,
                               const uint8_t pubX[32], const uint8_t pubY[32]) {
    // Canonical 順序：1, 3, -1, -2, -3 -> bytes 0x01, 0x03, 0x20, 0x21, 0x22
    cw.writeMapHeader(5);
    cw.writeInt(1);  cw.writeInt(2);
    cw.writeInt(3);  cw.writeInt(alg);
    cw.writeInt(-1); cw.writeInt(1);
    cw.writeInt(-2); cw.writeBytes(pubX, 32);
    cw.writeInt(-3); cw.writeBytes(pubY, 32);
    return cw.ok();
  }

  bool wrapStatelessCred(const uint8_t wrapKey[32], const uint8_t rpIdHash[32],
                         const uint8_t privKey[32], uint8_t credProtect,
                         bool hmacSecret,
                         uint8_t outCredId[STATELESS_CRED_ID_LEN]) {
    uint8_t nonce[12] = {0};
    if (!crypto_.randomBytes(nonce, sizeof(nonce))) return false;
    uint8_t pt[STATELESS_PT_LEN] = {0};
    memcpy(pt, privKey, 32);
    pt[32] = hmacSecret ? 0x01U : 0x00U;
    pt[33] = credProtect;

    uint8_t aad[33];
    memcpy(aad, rpIdHash, 32);
    aad[32] = STATELESS_CRED_VER;

    outCredId[0] = STATELESS_CRED_VER;
    memcpy(outCredId + 1, nonce, sizeof(nonce));
    bool ok = crypto_.aes256GcmEncrypt(
        wrapKey, nonce, aad, sizeof(aad),
        pt, sizeof(pt),
        outCredId + 1 + 12,
        outCredId + 1 + 12 + STATELESS_PT_LEN);
    skey::secureZero(pt, sizeof(pt));
    skey::secureZero(nonce, sizeof(nonce));
    if (!ok) skey::secureZero(outCredId, STATELESS_CRED_ID_LEN);
    return ok;
  }

  bool unwrapStatelessCred(const uint8_t wrapKey[32], const uint8_t rpIdHash[32],
                           const uint8_t* credId, size_t credIdLen,
                           uint8_t outPrivKey[32], uint8_t& outCredProtect,
                           bool& outHmacSecret) {
    outCredProtect = 1;
    outHmacSecret = false;
    if (!credId || credIdLen != STATELESS_CRED_ID_LEN || credId[0] != STATELESS_CRED_VER) {
      return false;
    }
    uint8_t aad[33];
    memcpy(aad, rpIdHash, 32);
    aad[32] = STATELESS_CRED_VER;

    uint8_t pt[STATELESS_PT_LEN] = {0};
    bool ok = crypto_.aes256GcmDecrypt(
        wrapKey, credId + 1, aad, sizeof(aad),
        credId + 1 + 12, STATELESS_PT_LEN,
        credId + 1 + 12 + STATELESS_PT_LEN, pt);
    if (ok) {
      if (pt[33] < 1 || pt[33] > 3) {
        skey::secureZero(pt, sizeof(pt));
        return false;
      }
      memcpy(outPrivKey, pt, 32);
      outHmacSecret = (pt[32] & 0x01U) != 0;
      outCredProtect = pt[33];
    }
    skey::secureZero(pt, sizeof(pt));
    return ok;
  }

  static bool parseDescriptorList(CborReader& r, Span* outList, size_t maxItems, size_t& outCount) {
    outCount = 0;
    size_t count = 0;
    if (!r.readArrayHeader(count)) return false;
    for (size_t i = 0; i < count; ++i) {
      size_t mLen = 0;
      if (!r.readMapHeader(mLen)) return false;
      bool isPublicKey = false;
      Span idSpan;
      Span seen[16];
      size_t seenCount = 0;
      for (size_t j = 0; j < mLen; ++j) {
        const char* kPtr = nullptr; size_t kLen = 0;
        if (!r.readText(kPtr, kLen)) return false;
        if (!recordUniqueTextKey(seen, seenCount, 16, kPtr, kLen)) return false;
        if (CborReader::textEquals(kPtr, kLen, "type")) {
          const char* vPtr = nullptr; size_t vLen = 0;
          if (!r.readText(vPtr, vLen)) return false;
          isPublicKey = CborReader::textEquals(vPtr, vLen, "public-key");
        } else if (CborReader::textEquals(kPtr, kLen, "id")) {
          if (!r.readBytes(idSpan.ptr, idSpan.len)) return false;
        } else {
          if (!r.skipValue()) return false;
        }
      }
      if (isPublicKey && idSpan.ptr &&
          (idSpan.len == FIDO_RK_CRED_ID_LEN || idSpan.len == STATELESS_CRED_ID_LEN) &&
          outCount < maxItems) {
        outList[outCount++] = idSpan;
      }
    }
    return true;
  }

  // ------------------------------------------------------------
  // 0x04 authenticatorGetInfo（CTAP2.1 Canonical CBOR）
  // ------------------------------------------------------------
  bool handleGetInfo(uint8_t* resp, size_t maxResp, size_t& outRespLen) {
    resp[0] = CTAP2_OK;
    CborWriter w(resp + 1, maxResp - 1);
    w.writeMapHeader(12);

    // 1: versions
    w.writeUint(1);
    w.writeArrayHeader(3);
    w.writeText("FIDO_2_0");
    w.writeText("FIDO_2_1_PRE");
    w.writeText("FIDO_2_1");

    // 2: extensions
    w.writeUint(2);
    w.writeArrayHeader(2);
    w.writeText("credProtect");
    w.writeText("hmac-secret");

    // 3: aaguid
    w.writeUint(3);
    w.writeBytes(kSkeyAaguid, sizeof(kSkeyAaguid));

    // 4: options（Canonical 順序："rk" len 2, "up" len 2, "plat" len 4, "credMgmt" len 8, "clientPin" len 9, "pinUvAuthToken" len 14）
    w.writeUint(4);
    w.writeMapHeader(6);
    w.writeText("rk");             w.writeBool(true);
    w.writeText("up");             w.writeBool(true);
    w.writeText("plat");           w.writeBool(false);
    w.writeText("credMgmt");       w.writeBool(true);
    w.writeText("clientPin");      w.writeBool(store_.hasPin());
    w.writeText("pinUvAuthToken"); w.writeBool(true);

    // 5: maxMsgSize
    w.writeUint(5);
    w.writeUint(2048);

    // 6: pinUvAuthProtocols
    w.writeUint(6);
    w.writeArrayHeader(2);
    w.writeUint(2);
    w.writeUint(1);

    // 7: maxCredentialCountInList
    w.writeUint(7);
    w.writeUint(16);

    // 8: maxCredentialIdLength
    w.writeUint(8);
    w.writeUint(128);

    // 9: transports
    w.writeUint(9);
    w.writeArrayHeader(1);
    w.writeText("usb");

    // 10: algorithms
    w.writeUint(10);
    w.writeArrayHeader(1);
    w.writeMapHeader(2);
    w.writeText("alg");  w.writeInt(COSE_ALG_ES256);
    w.writeText("type"); w.writeText("public-key");

    // 13: minPINLength
    w.writeUint(13);
    w.writeUint(4);

    // 20: remainingDiscoverableCredentials
    size_t maxRk = store_.maxResidentKeys();
    size_t curRk = store_.residentKeyCount();
    w.writeUint(20);
    w.writeUint((maxRk > curRk) ? (maxRk - curRk) : 0);

    if (!w.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    outRespLen = 1 + w.length();
    return true;
  }

  // ------------------------------------------------------------
  // 0x0B authenticatorSelection
  // ------------------------------------------------------------
  bool handleSelection(uint32_t cid, uint8_t* resp, size_t& outRespLen) {
    UpResult r = prompt_.requestUserPresence(cid, UpOp::SELECT, "Select SKey", "", FIDO_UP_TIMEOUT_MS);
    return writeStatus(resp, outRespLen, (r == UpResult::APPROVED) ? CTAP2_OK : mapUpError(r));
  }

  // ------------------------------------------------------------
  // 0x06 authenticatorClientPIN（Protocol 2 & Protocol 1）
  // ------------------------------------------------------------
  bool handleClientPin(const uint8_t* body, size_t bodyLen,
                       uint8_t* resp, size_t maxResp, size_t& outRespLen,
                       uint32_t nowMs) {
    CborReader r(body, bodyLen);
    size_t mLen = 0;
    if (!r.readMapHeader(mLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);

    uint64_t proto = 0;
    uint64_t subCmd = 0;
    bool hasPeerKey = false;
    uint8_t peerX[32] = {0}, peerY[32] = {0};
    const uint8_t* pinUvAuthParam = nullptr; size_t pinUvAuthParamLen = 0;
    const uint8_t* newPinEnc = nullptr;      size_t newPinEncLen = 0;
    const uint8_t* pinHashEnc = nullptr;     size_t pinHashEncLen = 0;
    bool hasPerms = false;
    uint64_t perms = 0;
    bool hasRpId = false;
    const char* rpIdPtr = nullptr; size_t rpIdLen = 0;

    bool haveKey = false;
    uint64_t prevKey = 0;
    for (size_t i = 0; i < mLen; ++i) {
      uint64_t key = 0;
      if (!r.readUint(key)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      if (haveKey && key <= prevKey) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      haveKey = true; prevKey = key;
      switch (key) {
        case 1: if (!r.readUint(proto)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR); break;
        case 2: if (!r.readUint(subCmd)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR); break;
        case 3:
          if (!parseCoseP256Key(r, peerX, peerY)) {
            return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
          }
          hasPeerKey = true;
          break;
        case 4: if (!r.readBytes(pinUvAuthParam, pinUvAuthParamLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR); break;
        case 5: if (!r.readBytes(newPinEnc, newPinEncLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR); break;
        case 6: if (!r.readBytes(pinHashEnc, pinHashEncLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR); break;
        case 9:
          if (!r.readUint(perms)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          hasPerms = true;
          break;
        case 10:
          if (!r.readText(rpIdPtr, rpIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          hasRpId = true;
          break;
        default:
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
      }
    }
    if (r.hasMore()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);

    if (subCmd == PIN_CMD_GET_RETRIES) {
      resp[0] = CTAP2_OK;
      CborWriter w(resp + 1, maxResp - 1);
      bool pwrBlocked = (pinPowerCycleRetries_ == 0);
      w.writeMapHeader(pwrBlocked ? 2 : 1);
      w.writeUint(3); w.writeUint(store_.getPinRetries());
      if (pwrBlocked) { w.writeUint(4); w.writeBool(true); }
      if (!w.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      outRespLen = 1 + w.length();
      return true;
    }

    if (subCmd == PIN_CMD_GET_KEY_AGREEMENT) {
      if (proto != 1 && proto != 2) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
      if (!ensureEcdhKey()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      resp[0] = CTAP2_OK;
      CborWriter w(resp + 1, maxResp - 1);
      w.writeMapHeader(1);
      w.writeUint(1);
      if (!writeCoseKeyP256(w, COSE_ALG_ECDH_HKDF, ecdhPubX_, ecdhPubY_)) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      outRespLen = 1 + w.length();
      return true;
    }

    if (locked_) return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
    if (proto != 1 && proto != 2) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
    if (!hasPeerKey) return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);

    SharedKeys shared;
    if (!deriveSharedSecret(static_cast<uint8_t>(proto), peerX, peerY, shared)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
    }

    if (subCmd == PIN_CMD_SET_PIN) {
      if (store_.hasPin()) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED); }
      if (!newPinEnc || !pinUvAuthParam) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER); }
      if (!verifyMac(shared.proto, shared.hmacKey, newPinEnc, newPinEncLen, pinUvAuthParam, pinUvAuthParamLen)) {
        shared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_INVALID);
      }
      uint8_t plainPin[128] = {0};
      size_t plainLen = 0;
      bool decOk = (newPinEncLen <= sizeof(plainPin) + 16U) &&
                   decryptPinData(shared, newPinEnc, newPinEncLen, plainPin, sizeof(plainPin), plainLen);
      shared.wipe();
      if (!decOk || plainLen != 64U) {
        skey::secureZero(plainPin, sizeof(plainPin));
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_POLICY_VIOLATION);
      }
      const uint8_t* pinPtr = nullptr; size_t pinLen = 0;
      if (!extractValidNewPin(plainPin, plainLen, pinPtr, pinLen)) {
        skey::secureZero(plainPin, sizeof(plainPin));
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_POLICY_VIOLATION);
      }
      uint8_t pinDigest[32] = {0};
      uint8_t pinRecord[32] = {0};
      bool ok = crypto_.sha256(pinPtr, pinLen, pinDigest) &&
                computePinRecord(pinDigest, pinRecord) &&
                store_.setPinHashRecord(pinRecord, PIN_MAX_RETRIES);
      skey::secureZero(plainPin, sizeof(plainPin));
      skey::secureZero(pinDigest, sizeof(pinDigest));
      skey::secureZero(pinRecord, sizeof(pinRecord));
      if (!ok) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      pinPowerCycleRetries_ = PIN_PWR_MAX_RETRIES;
      return writeStatus(resp, outRespLen, CTAP2_OK);
    }

    if (subCmd == PIN_CMD_CHANGE_PIN) {
      if (!store_.hasPin()) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_NOT_SET); }
      uint8_t retries = store_.getPinRetries();
      if (retries == 0) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_BLOCKED); }
      if (pinPowerCycleRetries_ == 0) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_BLOCKED); }
      if (!newPinEnc || !pinHashEnc || !pinUvAuthParam) {
        shared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
      }
      if (newPinEncLen + pinHashEncLen > 256U) {
        shared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_REQUEST_TOO_LARGE);
      }
      uint8_t macInput[256];
      memcpy(macInput, newPinEnc, newPinEncLen);
      memcpy(macInput + newPinEncLen, pinHashEnc, pinHashEncLen);
      bool macOk = verifyMac(shared.proto, shared.hmacKey, macInput, newPinEncLen + pinHashEncLen,
                             pinUvAuthParam, pinUvAuthParamLen);
      skey::secureZero(macInput, newPinEncLen + pinHashEncLen);
      if (!macOk) {
        shared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_INVALID);
      }

      // 先扣減重試次數（fail-closed：寫入失敗直接拒絕驗證，防止無限重試）
      retries--;
      if (!store_.setPinRetries(retries)) {
        shared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      pinPowerCycleRetries_--;

      uint8_t oldHashBuf[32] = {0};
      size_t oldHashLen = 0;
      bool decHashOk = decryptPinData(shared, pinHashEnc, pinHashEncLen, oldHashBuf, sizeof(oldHashBuf), oldHashLen) &&
                       oldHashLen == 16U;
      bool pinMatch = decHashOk && checkPinHash16(oldHashBuf);
      skey::secureZero(oldHashBuf, sizeof(oldHashBuf));
      if (!pinMatch) {
        shared.wipe();
        rotateEcdhKey();
        if (retries == 0) {
          clearPinToken();
          return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_BLOCKED);
        }
        if (pinPowerCycleRetries_ == 0) {
          clearPinToken();
          return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_BLOCKED);
        }
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_INVALID);
      }

      // 舊 PIN 已驗證通過：立即重置重試次數，避免後續新 PIN 違反政策反而扣光重試
      {
        uint8_t oldRetries = static_cast<uint8_t>(retries + 1U);
        if (!store_.setPinRetries(PIN_MAX_RETRIES) && !store_.setPinRetries(PIN_MAX_RETRIES)) {
          store_.setPinRetries(oldRetries);
          shared.wipe();
          return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
        }
        pinPowerCycleRetries_ = PIN_PWR_MAX_RETRIES;
      }

      uint8_t plainPin[128] = {0};
      size_t plainLen = 0;
      bool decOk = (newPinEncLen <= sizeof(plainPin) + 16U) &&
                   decryptPinData(shared, newPinEnc, newPinEncLen, plainPin, sizeof(plainPin), plainLen);
      shared.wipe();
      if (!decOk || plainLen != 64U) {
        skey::secureZero(plainPin, sizeof(plainPin));
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_POLICY_VIOLATION);
      }
      const uint8_t* pinPtr = nullptr; size_t pinLen = 0;
      if (!extractValidNewPin(plainPin, plainLen, pinPtr, pinLen)) {
        skey::secureZero(plainPin, sizeof(plainPin));
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_POLICY_VIOLATION);
      }
      uint8_t pinDigest[32] = {0};
      uint8_t pinRecord[32] = {0};
      bool hashReady = crypto_.sha256(pinPtr, pinLen, pinDigest) &&
                       computePinRecord(pinDigest, pinRecord);
      bool ok = hashReady && store_.setPinHashRecord(pinRecord, PIN_MAX_RETRIES);
      skey::secureZero(plainPin, sizeof(plainPin));
      skey::secureZero(pinDigest, sizeof(pinDigest));
      skey::secureZero(pinRecord, sizeof(pinRecord));
      if (hashReady) clearPinToken(); // setPinHashRecord 可能已寫入新 pinHash，部分失敗亦須作廢舊 token
      if (!ok) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      pinPowerCycleRetries_ = PIN_PWR_MAX_RETRIES;
      return writeStatus(resp, outRespLen, CTAP2_OK);
    }

    if (subCmd == PIN_CMD_GET_PIN_TOKEN || subCmd == PIN_CMD_GET_TOKEN_WITH_PERMS) {
      if (!store_.hasPin()) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_NOT_SET); }
      uint8_t retries = store_.getPinRetries();
      if (retries == 0) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_BLOCKED); }
      if (pinPowerCycleRetries_ == 0) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_BLOCKED); }
      if (!pinHashEnc) { shared.wipe(); return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER); }
      if (subCmd == PIN_CMD_GET_TOKEN_WITH_PERMS) {
        if (!hasPerms || perms == 0) {
          shared.wipe();
          return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
        }
        if ((perms & ~static_cast<uint64_t>(PERM_MC | PERM_GA | PERM_CM)) != 0) {
          shared.wipe();
          return writeStatus(resp, outRespLen, CTAP2_ERR_UNAUTHORIZED_PERMISSION);
        }
        if (hasRpId && !isValidRpId(rpIdPtr, rpIdLen)) {
          shared.wipe();
          return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
        }
      }

      // 先扣減重試次數（fail-closed：寫入失敗直接拒絕驗證，防止無限重試）
      retries--;
      if (!store_.setPinRetries(retries)) {
        shared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      pinPowerCycleRetries_--;

      uint8_t pinHashBuf[32] = {0};
      size_t pinHashLen = 0;
      bool decOk = decryptPinData(shared, pinHashEnc, pinHashEncLen, pinHashBuf, sizeof(pinHashBuf), pinHashLen) &&
                   pinHashLen == 16U;
      bool pinMatch = decOk && checkPinHash16(pinHashBuf);
      skey::secureZero(pinHashBuf, sizeof(pinHashBuf));
      if (!pinMatch) {
        shared.wipe();
        rotateEcdhKey();
        if (retries == 0) {
          clearPinToken();
          return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_BLOCKED);
        }
        if (pinPowerCycleRetries_ == 0) {
          clearPinToken();
          return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_BLOCKED);
        }
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_INVALID);
      }

      {
        uint8_t oldRetries = static_cast<uint8_t>(retries + 1U);
        if (!store_.setPinRetries(PIN_MAX_RETRIES) && !store_.setPinRetries(PIN_MAX_RETRIES)) {
          store_.setPinRetries(oldRetries);
          shared.wipe();
          return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
        }
      }
      pinPowerCycleRetries_ = PIN_PWR_MAX_RETRIES;

      clearPinToken();
      if (!crypto_.randomBytes(pinToken_, sizeof(pinToken_))) {
        shared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      pinTokenValid_ = true;
      pinTokenProto_ = shared.proto;
      pinTokenPerms_ = (subCmd == PIN_CMD_GET_PIN_TOKEN)
                           ? static_cast<uint8_t>(PERM_MC | PERM_GA)
                           : static_cast<uint8_t>(perms & 0xFFU);
      pinTokenInUse_ = false;
      pinTokenInitialExpiryMs_ = nowMs + PIN_TOKEN_INITIAL_USE_MS;
      pinTokenExpiryMs_ = nowMs + PIN_TOKEN_TTL_MS;
      if (subCmd == PIN_CMD_GET_TOKEN_WITH_PERMS && hasRpId) {
        if (!crypto_.sha256(reinterpret_cast<const uint8_t*>(rpIdPtr), rpIdLen, pinTokenRpHash_)) {
          clearPinToken();
          shared.wipe();
          return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
        }
        pinTokenHasRp_ = true;
      }

      uint8_t encToken[64] = {0};
      size_t encLen = 0;
      bool encOk = encryptPinData(shared, pinToken_, sizeof(pinToken_), encToken, sizeof(encToken), encLen);
      shared.wipe();
      if (!encOk) {
        clearPinToken();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }

      resp[0] = CTAP2_OK;
      CborWriter w(resp + 1, maxResp - 1);
      w.writeMapHeader(1);
      w.writeUint(2); w.writeBytes(encToken, encLen);
      skey::secureZero(encToken, sizeof(encToken));
      if (!w.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      outRespLen = 1 + w.length();
      return true;
    }

    shared.wipe();
    return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_COMMAND);
  }

  // ------------------------------------------------------------
  // 0x01 authenticatorMakeCredential（Stateless + Discoverable RK）
  // ------------------------------------------------------------
  bool handleMakeCredential(uint32_t cid, const uint8_t* body, size_t bodyLen,
                            uint8_t* resp, size_t maxResp, size_t& outRespLen,
                            uint32_t nowMs) {
    CborReader r(body, bodyLen);
    size_t mapLen = 0;
    if (!r.readMapHeader(mapLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);

    const uint8_t* clientDataHash = nullptr; size_t clientDataHashLen = 0;
    const char* rpIdPtr = nullptr;           size_t rpIdLen = 0;
    const uint8_t* userIdPtr = nullptr;      size_t userIdLen = 0;
    const char* userNamePtr = nullptr;       size_t userNameLen = 0;
    const char* userDispPtr = nullptr;       size_t userDispLen = 0;
    bool hasParams = false, hasEs256 = false;
    const uint8_t* pinParam = nullptr;       size_t pinParamLen = 0;
    uint64_t pinProto = 0;
    bool optRk = false, optUv = false, optUpInvalid = false;
    uint8_t credProtect = 1;
    bool hasCredProtectExt = false;
    bool extHmacSecret = false;
    Span excludeList[FIDO_MAX_CRED_LIST];
    size_t excludeCount = 0;

    bool haveMcKey = false;
    uint64_t prevMcKey = 0;
    for (size_t i = 0; i < mapLen; ++i) {
      uint64_t key = 0;
      if (!r.readUint(key)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      if (haveMcKey && key <= prevMcKey) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      haveMcKey = true; prevMcKey = key;
      switch (key) {
        case 1:
          if (!r.readBytes(clientDataHash, clientDataHashLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 2: {
          size_t m = 0;
          if (!r.readMapHeader(m)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          Span seen[16]; size_t seenCount = 0;
          for (size_t j = 0; j < m; ++j) {
            const char* k = nullptr; size_t kl = 0;
            if (!r.readText(k, kl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (!recordUniqueTextKey(seen, seenCount, 16, k, kl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(k, kl, "id")) {
              if (!r.readText(rpIdPtr, rpIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;
        }
        case 3: {
          size_t m = 0;
          if (!r.readMapHeader(m)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          Span seen[16]; size_t seenCount = 0;
          for (size_t j = 0; j < m; ++j) {
            const char* k = nullptr; size_t kl = 0;
            if (!r.readText(k, kl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (!recordUniqueTextKey(seen, seenCount, 16, k, kl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(k, kl, "id")) {
              if (!r.readBytes(userIdPtr, userIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (CborReader::textEquals(k, kl, "name")) {
              if (!r.readText(userNamePtr, userNameLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (CborReader::textEquals(k, kl, "displayName")) {
              if (!r.readText(userDispPtr, userDispLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;
        }
        case 4: {
          hasParams = true;
          size_t arrLen = 0;
          if (!r.readArrayHeader(arrLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          for (size_t j = 0; j < arrLen; ++j) {
            size_t pm = 0;
            if (!r.readMapHeader(pm)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            bool isPk = false, isEs = false;
            Span seen[16]; size_t seenCount = 0;
            for (size_t k = 0; k < pm; ++k) {
              const char* pk = nullptr; size_t pkl = 0;
              if (!r.readText(pk, pkl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
              if (!recordUniqueTextKey(seen, seenCount, 16, pk, pkl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
              if (CborReader::textEquals(pk, pkl, "type")) {
                const char* v = nullptr; size_t vl = 0;
                if (!r.readText(v, vl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                isPk = CborReader::textEquals(v, vl, "public-key");
              } else if (CborReader::textEquals(pk, pkl, "alg")) {
                int64_t alg = 0;
                if (!r.readInt(alg)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                isEs = (alg == COSE_ALG_ES256);
              } else if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
            if (isPk && isEs) hasEs256 = true;
          }
          break;
        }
        case 5:
          if (!parseDescriptorList(r, excludeList, FIDO_MAX_CRED_LIST, excludeCount)) {
            return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;
        case 6: {
          size_t em = 0;
          if (!r.readMapHeader(em)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          Span seen[16]; size_t seenCount = 0;
          for (size_t j = 0; j < em; ++j) {
            const char* ek = nullptr; size_t ekl = 0;
            if (!r.readText(ek, ekl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (!recordUniqueTextKey(seen, seenCount, 16, ek, ekl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(ek, ekl, "credProtect")) {
              uint64_t pol = 0;
              if (!r.readUint(pol) || pol < 1 || pol > 3) {
                return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
              }
              credProtect = static_cast<uint8_t>(pol);
              hasCredProtectExt = true;
            } else if (CborReader::textEquals(ek, ekl, "hmac-secret")) {
              bool hs = false;
              if (!r.readBool(hs)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
              if (hs) extHmacSecret = true;
            } else if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;
        }
        case 7: {
          size_t om = 0;
          if (!r.readMapHeader(om)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          Span seen[16]; size_t seenCount = 0;
          for (size_t j = 0; j < om; ++j) {
            const char* okk = nullptr; size_t okl = 0; bool val = false;
            if (!r.readText(okk, okl) || !r.readBool(val)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (!recordUniqueTextKey(seen, seenCount, 16, okk, okl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(okk, okl, "rk")) optRk = val;
            else if (CborReader::textEquals(okk, okl, "uv")) optUv = val;
            else if (CborReader::textEquals(okk, okl, "up")) {
              if (!val) optUpInvalid = true;
            }
            else return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_OPTION);
          }
          break;
        }
        case 8:
          if (!r.readBytes(pinParam, pinParamLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 9:
          if (!r.readUint(pinProto)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        default:
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
      }
    }

    if (r.hasMore()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
    if (!clientDataHash || !rpIdPtr || !userIdPtr || !hasParams) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
    }
    if (clientDataHashLen != 32 || rpIdLen == 0 || rpIdLen > FIDO_MAX_RP_ID_LEN ||
        userIdLen == 0 || userIdLen > FIDO_MAX_USER_ID_LEN ||
        userNameLen > 64 || userDispLen > 64) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_LENGTH);
    }
    if (!isValidRpId(rpIdPtr, rpIdLen) ||
        !hasNoControlChars(userNamePtr, userNameLen) ||
        !hasNoControlChars(userDispPtr, userDispLen)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
    }
    if (optUpInvalid) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_OPTION);
    if (!hasEs256) return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_ALGORITHM);

    uint8_t rpIdHash[32] = {0};
    if (!crypto_.sha256(reinterpret_cast<const uint8_t*>(rpIdPtr), rpIdLen, rpIdHash)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    bool uvVerified = false;
    if (pinParam != nullptr) {
      if (!store_.hasPin()) return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_NOT_SET);
      uint8_t authRc = verifyPinUvToken(pinProto, pinParam, pinParamLen,
                                        clientDataHash, PERM_MC, rpIdHash, nowMs);
      if (authRc != CTAP2_OK) return writeStatus(resp, outRespLen, authRc);
      uvVerified = true;
    } else if (store_.hasPin()) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_REQUIRED);
    } else if (optUv) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_NOT_SET);
    }

    char rpLabel[65], userLabel[65];
    copyTailTruncated(rpLabel, sizeof(rpLabel), rpIdPtr, rpIdLen);
    if (userDispPtr && userDispLen > 0) copyTruncated(userLabel, sizeof(userLabel), userDispPtr, userDispLen);
    else copyTruncated(userLabel, sizeof(userLabel), userNamePtr, userNameLen);

    // CTAP2.1 §6.1：先確認 UP 再回報 excludeList；UP 完成後（核准或拒絕）立即清除 mc/ga 權限
    UpResult upRes = prompt_.requestUserPresence(cid, UpOp::REGISTER, rpLabel, userLabel, FIDO_UP_TIMEOUT_MS);
    if (uvVerified) consumeUpPermissions();
    if (upRes != UpResult::APPROVED) return writeStatus(resp, outRespLen, mapUpError(upRes));

    uint8_t wrapKey[32] = {0};
    if (!deriveWrapKey(wrapKey)) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);

    for (size_t i = 0; i < excludeCount; ++i) {
      ResidentKeyRecord tmpRk;
      bool matched = store_.findResidentKeyByCredId(
          rpIdHash, excludeList[i].ptr, excludeList[i].len, tmpRk);
      tmpRk.wipeSecrets();
      if (!matched) {
        uint8_t tmpPriv[32] = {0}, tmpProt = 0;
        bool tmpHmac = false;
        matched = unwrapStatelessCred(wrapKey, rpIdHash, excludeList[i].ptr,
                                      excludeList[i].len, tmpPriv, tmpProt, tmpHmac);
        skey::secureZero(tmpPriv, sizeof(tmpPriv));
      }
      if (matched) {
        skey::secureZero(wrapKey, sizeof(wrapKey));
        return writeStatus(resp, outRespLen, CTAP2_ERR_CREDENTIAL_EXCLUDED);
      }
    }

    uint8_t privKey[32] = {0}, pubX[32] = {0}, pubY[32] = {0};
    uint8_t credIdBuf[STATELESS_CRED_ID_LEN] = {0};
    size_t credIdLen = 0;
    bool ok = crypto_.p256GenerateKeyPair(privKey, pubX, pubY);
    if (ok) {
      if (optRk) {
        credIdLen = FIDO_RK_CRED_ID_LEN;
        ok = crypto_.randomBytes(credIdBuf, credIdLen);
        if (ok) {
          ResidentKeyRecord rec;
          memcpy(rec.rpIdHash, rpIdHash, 32);
          memcpy(rec.credId, credIdBuf, FIDO_RK_CRED_ID_LEN);
          memcpy(rec.privKey, privKey, 32);
          memcpy(rec.userId, userIdPtr, userIdLen);
          rec.userIdLen = static_cast<uint8_t>(userIdLen);
          memcpy(rec.rpId, rpIdPtr, rpIdLen);
          rec.rpId[rpIdLen] = '\0';
          copyTruncated(rec.userName, sizeof(rec.userName), userNamePtr, userNameLen);
          copyTruncated(rec.userDisplayName, sizeof(rec.userDisplayName), userDispPtr, userDispLen);
          rec.credProtect = credProtect;
          rec.hmacSecret = extHmacSecret;
          ok = store_.putResidentKey(rec);
          rec.wipeSecrets();
          if (!ok) {
            skey::secureZero(wrapKey, sizeof(wrapKey));
            skey::secureZero(privKey, sizeof(privKey));
            return writeStatus(resp, outRespLen, CTAP2_ERR_KEY_STORE_FULL);
          }
        }
      } else {
        credIdLen = STATELESS_CRED_ID_LEN;
        ok = wrapStatelessCred(wrapKey, rpIdHash, privKey, credProtect, extHmacSecret, credIdBuf);
      }
    }
    skey::secureZero(wrapKey, sizeof(wrapKey));
    if (!ok) {
      skey::secureZero(privKey, sizeof(privKey));
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    uint8_t coseBuf[96] = {0};
    CborWriter cw(coseBuf, sizeof(coseBuf));
    if (!writeCoseKeyP256(cw, COSE_ALG_ES256, pubX, pubY)) {
      skey::secureZero(privKey, sizeof(privKey));
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    size_t extCount = (hasCredProtectExt ? 1U : 0U) + (extHmacSecret ? 1U : 0U);
    uint8_t extBuf[96] = {0};
    size_t extLen = 0;
    if (extCount > 0) {
      CborWriter ew(extBuf, sizeof(extBuf));
      ew.writeMapHeader(extCount);
      // Canonical order: "credProtect" (len 11, 'c') < "hmac-secret" (len 11, 'h')
      if (hasCredProtectExt) {
        ew.writeText("credProtect");
        ew.writeUint(credProtect);
      }
      if (extHmacSecret) {
        ew.writeText("hmac-secret");
        ew.writeBool(true);
      }
      if (!ew.ok()) {
        skey::secureZero(privKey, sizeof(privKey));
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      extLen = ew.length();
    }

    uint8_t flags = static_cast<uint8_t>(0x41U | (uvVerified ? 0x04U : 0x00U) |
                                         (extLen > 0 ? 0x80U : 0x00U));
    uint8_t authData[32 + 1 + 4 + 16 + 2 + STATELESS_CRED_ID_LEN + 96 + 96] = {0};
    size_t adLen = 0;
    memcpy(authData + adLen, rpIdHash, 32); adLen += 32;
    authData[adLen++] = flags;
    writeBe32(authData + adLen, 0); adLen += 4;
    memcpy(authData + adLen, kSkeyAaguid, sizeof(kSkeyAaguid)); adLen += sizeof(kSkeyAaguid);
    authData[adLen++] = static_cast<uint8_t>((credIdLen >> 8) & 0xFFU);
    authData[adLen++] = static_cast<uint8_t>(credIdLen & 0xFFU);
    memcpy(authData + adLen, credIdBuf, credIdLen); adLen += credIdLen;
    memcpy(authData + adLen, coseBuf, cw.length()); adLen += cw.length();
    if (extLen > 0) {
      memcpy(authData + adLen, extBuf, extLen);
      adLen += extLen;
    }

    uint8_t sigInput[sizeof(authData) + 32];
    memcpy(sigInput, authData, adLen);
    memcpy(sigInput + adLen, clientDataHash, 32);
    uint8_t sigHash[32] = {0}, derSig[80] = {0};
    size_t derSigLen = 0;
    ok = crypto_.sha256(sigInput, adLen + 32, sigHash) &&
         crypto_.p256EcdsaSignDer(privKey, sigHash, derSig, sizeof(derSig), derSigLen);
    skey::secureZero(privKey, sizeof(privKey));
    if (!ok) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);

    resp[0] = CTAP2_OK;
    CborWriter w(resp + 1, maxResp - 1);
    w.writeMapHeader(3);
    w.writeUint(1); w.writeText("packed");
    w.writeUint(2); w.writeBytes(authData, adLen);
    w.writeUint(3);
    w.writeMapHeader(2);
    w.writeText("alg"); w.writeInt(COSE_ALG_ES256);
    w.writeText("sig"); w.writeBytes(derSig, derSigLen);
    if (!w.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    outRespLen = 1 + w.length();
    return true;
  }

  // ------------------------------------------------------------
  // 0x02 authenticatorGetAssertion（Stateless + Discoverable RK）
  // ------------------------------------------------------------
  bool encodeAssertionResponse(uint8_t* resp, size_t maxResp, size_t& outRespLen,
                               const uint8_t rpIdHash[32],
                               const uint8_t* credId, size_t credIdLen,
                               const uint8_t privKey[32],
                               const uint8_t clientDataHash[32],
                               uint8_t flags, uint32_t signCount,
                               bool includeUser,
                               bool includeUserDetails,
                               const uint8_t* userId, uint8_t userIdLen,
                               const char* userName, const char* userDisp,
                               size_t numCredentials,
                               const uint8_t* hmacSecretEnc = nullptr,
                               size_t hmacSecretEncLen = 0) {
    uint8_t authData[37 + 128] = {0};
    size_t adLen = 37;
    memcpy(authData, rpIdHash, 32);
    authData[32] = flags;
    writeBe32(authData + 33, signCount);

    if (hmacSecretEnc && hmacSecretEncLen > 0) {
      authData[32] = static_cast<uint8_t>(authData[32] | 0x80U);
      CborWriter ew(authData + adLen, sizeof(authData) - adLen);
      ew.writeMapHeader(1);
      ew.writeText("hmac-secret");
      ew.writeBytes(hmacSecretEnc, hmacSecretEncLen);
      if (!ew.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      adLen += ew.length();
    }

    uint8_t sigInput[sizeof(authData) + 32];
    memcpy(sigInput, authData, adLen);
    memcpy(sigInput + adLen, clientDataHash, 32);
    uint8_t sigHash[32] = {0}, derSig[80] = {0};
    size_t derSigLen = 0;
    if (!crypto_.sha256(sigInput, adLen + 32, sigHash) ||
        !crypto_.p256EcdsaSignDer(privKey, sigHash, derSig, sizeof(derSig), derSigLen)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    size_t fields = 3;
    if (includeUser) fields++;
    if (numCredentials > 1) fields++;

    resp[0] = CTAP2_OK;
    CborWriter w(resp + 1, maxResp - 1);
    w.writeMapHeader(fields);
    // 1: credential (Canonical: "id" len 2 < "type" len 4)
    w.writeUint(1);
    w.writeMapHeader(2);
    w.writeText("id");   w.writeBytes(credId, credIdLen);
    w.writeText("type"); w.writeText("public-key");
    // 2: authData
    w.writeUint(2); w.writeBytes(authData, adLen);
    // 3: signature
    w.writeUint(3); w.writeBytes(derSig, derSigLen);
    // 4: user (Canonical: "id" len 2 < "name" len 4 < "displayName" len 11)
    if (includeUser) {
      size_t uFields = 1;
      bool hasName = includeUserDetails && (userName && userName[0] != '\0');
      bool hasDisp = includeUserDetails && (userDisp && userDisp[0] != '\0');
      if (hasName) uFields++;
      if (hasDisp) uFields++;
      w.writeUint(4);
      w.writeMapHeader(uFields);
      w.writeText("id"); w.writeBytes(userId, userIdLen);
      if (hasName) { w.writeText("name"); w.writeText(userName); }
      if (hasDisp) { w.writeText("displayName"); w.writeText(userDisp); }
    }
    // 5: numberOfCredentials
    if (numCredentials > 1) {
      w.writeUint(5); w.writeUint(numCredentials);
    }
    if (!w.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    outRespLen = 1 + w.length();
    return true;
  }

  bool handleGetAssertion(uint32_t cid, const uint8_t* body, size_t bodyLen,
                          uint8_t* resp, size_t maxResp, size_t& outRespLen,
                          uint32_t nowMs) {
    CborReader r(body, bodyLen);
    size_t mapLen = 0;
    if (!r.readMapHeader(mapLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);

    const char* rpIdPtr = nullptr;           size_t rpIdLen = 0;
    const uint8_t* clientDataHash = nullptr; size_t clientDataHashLen = 0;
    bool optUp = true, optUv = false;
    const uint8_t* pinParam = nullptr;       size_t pinParamLen = 0;
    uint64_t pinProto = 0;
    bool hasAllowList = false;
    Span allowList[FIDO_MAX_CRED_LIST];
    size_t allowCount = 0;

    // hmac-secret extension input
    bool hasHmacSecretReq = false;
    bool hsHasPeer = false;
    uint8_t hsPeerX[32] = {0}, hsPeerY[32] = {0};
    const uint8_t* hsSaltEnc = nullptr;  size_t hsSaltEncLen = 0;
    const uint8_t* hsSaltAuth = nullptr; size_t hsSaltAuthLen = 0;
    uint64_t hsProto = 1; // CTAP2.1 §12.5: default protocol 1 when omitted

    bool haveGaKey = false;
    uint64_t prevGaKey = 0;
    for (size_t i = 0; i < mapLen; ++i) {
      uint64_t key = 0;
      if (!r.readUint(key)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      if (haveGaKey && key <= prevGaKey) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      haveGaKey = true; prevGaKey = key;
      switch (key) {
        case 1:
          if (!r.readText(rpIdPtr, rpIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 2:
          if (!r.readBytes(clientDataHash, clientDataHashLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 3:
          hasAllowList = true;
          if (!parseDescriptorList(r, allowList, FIDO_MAX_CRED_LIST, allowCount)) {
            return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;
        case 4: {
          size_t em = 0;
          if (!r.readMapHeader(em)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          Span seen[16]; size_t seenCount = 0;
          for (size_t j = 0; j < em; ++j) {
            const char* ek = nullptr; size_t ekl = 0;
            if (!r.readText(ek, ekl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (!recordUniqueTextKey(seen, seenCount, 16, ek, ekl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(ek, ekl, "hmac-secret")) {
              hasHmacSecretReq = true;
              size_t hm = 0;
              if (!r.readMapHeader(hm)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
              bool haveHsKey = false;
              uint64_t prevHsKey = 0;
              for (size_t k = 0; k < hm; ++k) {
                uint64_t hk = 0;
                if (!r.readUint(hk)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                if (haveHsKey && hk <= prevHsKey) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                haveHsKey = true; prevHsKey = hk;
                switch (hk) {
                  case 1:
                    if (!parseCoseP256Key(r, hsPeerX, hsPeerY)) {
                      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
                    }
                    hsHasPeer = true;
                    break;
                  case 2:
                    if (!r.readBytes(hsSaltEnc, hsSaltEncLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                    break;
                  case 3:
                    if (!r.readBytes(hsSaltAuth, hsSaltAuthLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                    break;
                  case 4:
                    if (!r.readUint(hsProto)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                    break;
                  default:
                    if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                    break;
                }
              }
            } else if (!r.skipValue()) {
              return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
          }
          break;
        }
        case 5: {
          size_t om = 0;
          if (!r.readMapHeader(om)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          Span seen[16]; size_t seenCount = 0;
          for (size_t j = 0; j < om; ++j) {
            const char* okk = nullptr; size_t okl = 0; bool val = false;
            if (!r.readText(okk, okl) || !r.readBool(val)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (!recordUniqueTextKey(seen, seenCount, 16, okk, okl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(okk, okl, "up")) optUp = val;
            else if (CborReader::textEquals(okk, okl, "uv")) optUv = val;
            else return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_OPTION);
          }
          break;
        }
        case 6:
          if (!r.readBytes(pinParam, pinParamLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 7:
          if (!r.readUint(pinProto)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        default:
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
      }
    }

    if (r.hasMore()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
    if (!rpIdPtr || !clientDataHash) return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
    if (rpIdLen == 0 || rpIdLen > FIDO_MAX_RP_ID_LEN || clientDataHashLen != 32) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_LENGTH);
    }
    if (!isValidRpId(rpIdPtr, rpIdLen)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
    }
    if (!optUp && (optUv || hasHmacSecretReq)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_OPTION);
    }

    uint8_t rpIdHash[32] = {0};
    if (!crypto_.sha256(reinterpret_cast<const uint8_t*>(rpIdPtr), rpIdLen, rpIdHash)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    bool uvVerified = false;
    if (pinParam != nullptr) {
      if (!store_.hasPin()) return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_NOT_SET);
      uint8_t authRc = verifyPinUvToken(pinProto, pinParam, pinParamLen,
                                        clientDataHash, PERM_GA, rpIdHash, nowMs);
      if (authRc != CTAP2_OK) return writeStatus(resp, outRespLen, authRc);
      uvVerified = true;
    } else if (optUv) {
      return writeStatus(resp, outRespLen,
                         store_.hasPin() ? CTAP2_ERR_PIN_REQUIRED : CTAP2_ERR_PIN_NOT_SET);
    }
    if (!optUp && !uvVerified && !hasAllowList) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
    }
    if (hasAllowList && allowCount == 0) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
    }

    // 驗證並解密 hmac-secret 輸入鹽值
    SharedKeys hsShared;
    uint8_t hsSalts[64] = {0};
    size_t hsSaltLen = 0;
    if (hasHmacSecretReq) {
      if (!hsHasPeer || !hsSaltEnc || !hsSaltAuth) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
      }
      if (hsProto != 1 && hsProto != 2) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
      }
      if (!deriveSharedSecret(static_cast<uint8_t>(hsProto), hsPeerX, hsPeerY, hsShared)) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
      }
      if (!verifyMac(hsShared.proto, hsShared.hmacKey, hsSaltEnc, hsSaltEncLen,
                     hsSaltAuth, hsSaltAuthLen)) {
        hsShared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_INVALID);
      }
      if (!decryptPinData(hsShared, hsSaltEnc, hsSaltEncLen, hsSalts, sizeof(hsSalts), hsSaltLen) ||
          (hsSaltLen != 32U && hsSaltLen != 64U)) {
        skey::secureZero(hsSalts, sizeof(hsSalts));
        hsShared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_LENGTH);
      }
    }

    // 候選憑證收集（單一 slot 掃描，避免在 16KB fidoTask stack 上配置 64 筆 ResidentKeyRecord）
    ResidentKeyRecord firstMatch;
    uint8_t extraCredIds[FIDO_MAX_PENDING_GA][FIDO_RK_CRED_ID_LEN];
    uint8_t extraAllowIdx[FIDO_MAX_PENDING_GA] = {0};
    size_t extraCount = 0;
    size_t matchCount = 0;
    bool isStatelessMatch = false;
    bool matchedHasHmac = false;
    Span statelessCred;

    if (hasAllowList) {
      uint8_t wrapKey[32] = {0};
      bool haveWrap = deriveWrapKey(wrapKey);
      auto isAlreadyMatched = [&](const uint8_t* cid, size_t len) -> bool {
        if (matchCount == 0) return false;
        const uint8_t* firstPtr = isStatelessMatch ? statelessCred.ptr : firstMatch.credId;
        size_t firstLen = isStatelessMatch ? statelessCred.len : FIDO_RK_CRED_ID_LEN;
        if (len == firstLen && memcmp(cid, firstPtr, len) == 0) return true;
        for (size_t k = 0; k < extraCount; ++k) {
          const Span& prev = allowList[extraAllowIdx[k]];
          if (len == prev.len && memcmp(cid, prev.ptr, len) == 0) return true;
        }
        return false;
      };
      for (size_t i = 0; i < allowCount; ++i) {
        if (isAlreadyMatched(allowList[i].ptr, allowList[i].len)) continue;
        ResidentKeyRecord rk;
        if (store_.findResidentKeyByCredId(rpIdHash, allowList[i].ptr, allowList[i].len, rk)) {
          if (rk.credProtect >= 3 && !uvVerified) { rk.wipeSecrets(); continue; }
          if (matchCount == 0) {
            matchedHasHmac = rk.hmacSecret;
            firstMatch = rk;
            matchCount = 1;
          } else if (extraCount < FIDO_MAX_PENDING_GA) {
            extraAllowIdx[extraCount++] = static_cast<uint8_t>(i);
            ++matchCount;
          }
          rk.wipeSecrets();
          continue;
        }
        if (haveWrap) {
          uint8_t priv[32] = {0}, prot = 1;
          bool slHmac = false;
          if (unwrapStatelessCred(wrapKey, rpIdHash, allowList[i].ptr, allowList[i].len,
                                  priv, prot, slHmac)) {
            if (prot >= 3 && !uvVerified) { skey::secureZero(priv, sizeof(priv)); continue; }
            if (matchCount == 0) {
              memcpy(firstMatch.rpIdHash, rpIdHash, 32);
              memcpy(firstMatch.privKey, priv, 32);
              statelessCred = allowList[i];
              isStatelessMatch = true;
              matchedHasHmac = slHmac;
              matchCount = 1;
            } else if (extraCount < FIDO_MAX_PENDING_GA) {
              extraAllowIdx[extraCount++] = static_cast<uint8_t>(i);
              ++matchCount;
            }
            skey::secureZero(priv, sizeof(priv));
          }
        }
      }
      skey::secureZero(wrapKey, sizeof(wrapKey));
    } else {
      ResidentKeyRecord tmpRk;
      size_t maxSlots = store_.maxResidentKeys();
      for (size_t slot = 0; slot < maxSlots; ++slot) {
        if (!store_.getResidentKeyAtSlot(slot, tmpRk)) continue;
        if (memcmp(tmpRk.rpIdHash, rpIdHash, 32) != 0 ||
            (tmpRk.credProtect >= 2 && !uvVerified)) {
          tmpRk.wipeSecrets();
          continue;
        }
        if (matchCount == 0) {
          firstMatch = tmpRk;
          matchedHasHmac = tmpRk.hmacSecret;
          matchCount = 1;
        } else if (extraCount < FIDO_MAX_PENDING_GA) {
          memcpy(extraCredIds[extraCount++], tmpRk.credId, FIDO_RK_CRED_ID_LEN);
          ++matchCount;
        }
        tmpRk.wipeSecrets();
      }
    }

    if (matchCount == 0) {
      skey::secureZero(hsSalts, sizeof(hsSalts));
      hsShared.wipe();
      return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
    }

    if (optUp) {
      char rpLabel[65];
      copyTailTruncated(rpLabel, sizeof(rpLabel), rpIdPtr, rpIdLen);
      const char* uHint = (!isStatelessMatch && firstMatch.userName[0])
                              ? firstMatch.userName
                              : ((!isStatelessMatch && firstMatch.userDisplayName[0])
                                     ? firstMatch.userDisplayName : "");
      UpResult upRes = prompt_.requestUserPresence(cid, UpOp::SIGN_IN, rpLabel, uHint, FIDO_UP_TIMEOUT_MS);
      if (uvVerified) consumeUpPermissions();
      if (upRes != UpResult::APPROVED) {
        firstMatch.wipeSecrets();
        skey::secureZero(extraCredIds, sizeof(extraCredIds));
        skey::secureZero(hsSalts, sizeof(hsSalts));
        hsShared.wipe();
        return writeStatus(resp, outRespLen, mapUpError(upRes));
      }
    }

    uint32_t signCount = 0;
    if (optUp && store_.getBackupPolicy() == BackupPolicy::HARDWARE_BOUND) {
      if (!store_.nextSignCount(signCount)) {
        firstMatch.wipeSecrets();
        skey::secureZero(extraCredIds, sizeof(extraCredIds));
        skey::secureZero(hsSalts, sizeof(hsSalts));
        hsShared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
    }

    uint8_t flags = static_cast<uint8_t>((optUp ? 0x01U : 0x00U) | (uvVerified ? 0x04U : 0x00U));
    bool includeUser = (!isStatelessMatch && (optUp || uvVerified));
    const uint8_t* outCredId = isStatelessMatch ? statelessCred.ptr : firstMatch.credId;
    size_t outCredIdLen = isStatelessMatch ? statelessCred.len : FIDO_RK_CRED_ID_LEN;

    // 計算並加密 hmac-secret 回應（僅當請求與憑證皆啟用）
    uint8_t hsEncOut[80] = {0};
    size_t hsEncOutLen = 0;
    if (hasHmacSecretReq && matchedHasHmac) {
      uint8_t hmacRoot[32] = {0};
      uint8_t credRandom[32] = {0};
      uint8_t msg[3 + 32 + STATELESS_CRED_ID_LEN] = {0};
      uint8_t plainOut[64] = {0};
      memcpy(msg, uvVerified ? "UV1" : "UV0", 3);
      memcpy(msg + 3, rpIdHash, 32);
      memcpy(msg + 3 + 32, outCredId, outCredIdLen);
      bool hsOk = deriveHmacSecretRoot(hmacRoot) &&
                  crypto_.hmacSha256(hmacRoot, sizeof(hmacRoot), msg, 3 + 32 + outCredIdLen, credRandom) &&
                  crypto_.hmacSha256(credRandom, sizeof(credRandom), hsSalts, 32, plainOut) &&
                  (hsSaltLen == 32U ||
                   crypto_.hmacSha256(credRandom, sizeof(credRandom), hsSalts + 32, 32, plainOut + 32)) &&
                  encryptPinData(hsShared, plainOut, hsSaltLen, hsEncOut, sizeof(hsEncOut), hsEncOutLen);
      skey::secureZero(hmacRoot, sizeof(hmacRoot));
      skey::secureZero(credRandom, sizeof(credRandom));
      skey::secureZero(msg, sizeof(msg));
      skey::secureZero(plainOut, sizeof(plainOut));
      if (!hsOk) {
        firstMatch.wipeSecrets();
        skey::secureZero(extraCredIds, sizeof(extraCredIds));
        skey::secureZero(hsSalts, sizeof(hsSalts));
        hsShared.wipe();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
    }
    skey::secureZero(hsSalts, sizeof(hsSalts));
    hsShared.wipe();

    bool ok = encodeAssertionResponse(
        resp, maxResp, outRespLen,
        rpIdHash,
        outCredId, outCredIdLen,
        firstMatch.privKey,
        clientDataHash,
        flags, signCount,
        includeUser,
        uvVerified,
        firstMatch.userId, firstMatch.userIdLen,
        firstMatch.userName, firstMatch.userDisplayName,
        matchCount,
        (hsEncOutLen > 0) ? hsEncOut : nullptr, hsEncOutLen);
    skey::secureZero(hsEncOut, sizeof(hsEncOut));
    firstMatch.wipeSecrets();

    if (ok && extraCount > 0) {
      clearPendingAssertions();
      memcpy(pendingRpIdHash_, rpIdHash, 32);
      memcpy(pendingCdh_, clientDataHash, 32);
      pendingFlags_ = flags;
      pendingSignCnt_ = signCount;
      pendingExpiry_ = nowMs + NEXT_ASSERT_TTL_MS;
      pendingCid_ = cid;
      for (size_t i = 0; i < extraCount; ++i) {
        if (hasAllowList) {
          const Span& s = allowList[extraAllowIdx[i]];
          if (s.len <= STATELESS_CRED_ID_LEN) {
            memcpy(pendingCredIds_[pendingCount_], s.ptr, s.len);
            pendingCredLens_[pendingCount_++] = static_cast<uint8_t>(s.len);
          }
        } else {
          memcpy(pendingCredIds_[pendingCount_], extraCredIds[i], FIDO_RK_CRED_ID_LEN);
          pendingCredLens_[pendingCount_++] = static_cast<uint8_t>(FIDO_RK_CRED_ID_LEN);
        }
      }
    }
    skey::secureZero(extraCredIds, sizeof(extraCredIds));
    return ok;
  }

  // ------------------------------------------------------------
  // 0x08 authenticatorGetNextAssertion
  // ------------------------------------------------------------
  bool handleGetNextAssertion(uint32_t cid, uint8_t* resp, size_t maxResp, size_t& outRespLen,
                              uint32_t nowMs) {
    if (pendingIdx_ >= pendingCount_ ||
        static_cast<int32_t>(pendingExpiry_ - nowMs) <= 0) {
      clearPendingAssertions();
      return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
    }
    if (cid != pendingCid_) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
    }
    size_t idx = pendingIdx_++;
    const uint8_t* cidPtr = pendingCredIds_[idx];
    size_t cidLen = pendingCredLens_[idx];
    bool ok = false;
    bool uvFlag = ((pendingFlags_ & 0x04U) != 0);
    bool includeUser = ((pendingFlags_ & 0x05U) != 0);

    ResidentKeyRecord rk;
    if (cidLen == FIDO_RK_CRED_ID_LEN &&
        store_.findResidentKeyByCredId(pendingRpIdHash_, cidPtr, cidLen, rk)) {
      ok = encodeAssertionResponse(
          resp, maxResp, outRespLen,
          rk.rpIdHash, rk.credId, FIDO_RK_CRED_ID_LEN,
          rk.privKey, pendingCdh_,
          pendingFlags_, pendingSignCnt_,
          includeUser, uvFlag, rk.userId, rk.userIdLen, rk.userName, rk.userDisplayName,
          1);
      rk.wipeSecrets();
    } else if (cidLen == STATELESS_CRED_ID_LEN) {
      uint8_t wrapKey[32] = {0}, priv[32] = {0}, prot = 1;
      bool slHmac = false;
      bool unwrapped = deriveWrapKey(wrapKey) &&
                       unwrapStatelessCred(wrapKey, pendingRpIdHash_, cidPtr, cidLen,
                                           priv, prot, slHmac) &&
                       (prot < 3 || uvFlag);
      skey::secureZero(wrapKey, sizeof(wrapKey));
      if (!unwrapped) {
        skey::secureZero(priv, sizeof(priv));
        clearPendingAssertions();
        return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
      }
      ok = encodeAssertionResponse(
          resp, maxResp, outRespLen,
          pendingRpIdHash_, cidPtr, cidLen,
          priv, pendingCdh_,
          pendingFlags_, pendingSignCnt_,
          false, false, nullptr, 0, nullptr, nullptr,
          1);
      skey::secureZero(priv, sizeof(priv));
    } else {
      clearPendingAssertions();
      return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
    }

    if (pendingIdx_ >= pendingCount_) {
      clearPendingAssertions();
    }
    return ok;
  }

  // ------------------------------------------------------------
  // 0x0A authenticatorCredentialManagement（CTAP2.1 §6.8）
  // ------------------------------------------------------------
  uint8_t verifyCredMgmtAuth(uint8_t subCmd, const uint8_t* rawParams, size_t rawParamsLen,
                             uint64_t pinProto, const uint8_t* pinParam, size_t pinParamLen,
                             uint32_t nowMs) {
    if (!store_.hasPin()) return CTAP2_ERR_PIN_NOT_SET;
    if (!pinParam) return CTAP2_ERR_PIN_REQUIRED;
    if (pinProto != 1 && pinProto != 2) return CTAP2_ERR_PIN_AUTH_INVALID;
    if (!pinTokenValid_) return CTAP2_ERR_PIN_TOKEN_EXPIRED;
    if (isPinTokenExpired(nowMs)) {
      clearPinToken();
      return CTAP2_ERR_PIN_TOKEN_EXPIRED;
    }
    if (pinProto != pinTokenProto_) return CTAP2_ERR_PIN_AUTH_INVALID;
    if ((pinTokenPerms_ & PERM_CM) == 0) return CTAP2_ERR_PIN_AUTH_INVALID;
    if (pinTokenHasRp_ && subCmd != CM_CMD_ENUMERATE_CREDS_BEGIN) {
      return CTAP2_ERR_PIN_AUTH_INVALID;
    }
    if (rawParamsLen > 511U) return CTAP2_ERR_REQUEST_TOO_LARGE;

    uint8_t msg[512];
    msg[0] = subCmd;
    if (rawParamsLen > 0 && rawParams) {
      memcpy(msg + 1, rawParams, rawParamsLen);
    }
    bool ok = verifyMac(pinTokenProto_, pinToken_, msg, 1 + rawParamsLen, pinParam, pinParamLen);
    skey::secureZero(msg, 1 + rawParamsLen);
    if (ok) pinTokenInUse_ = true;
    return ok ? CTAP2_OK : CTAP2_ERR_PIN_AUTH_INVALID;
  }

  static bool parseCredDescriptorMap(CborReader& r, Span& outId) {
    size_t m = 0;
    if (!r.readMapHeader(m)) return false;
    bool isPk = false;
    outId = Span{};
    Span seen[16];
    size_t seenCount = 0;
    for (size_t i = 0; i < m; ++i) {
      const char* k = nullptr; size_t kl = 0;
      if (!r.readText(k, kl)) return false;
      if (!recordUniqueTextKey(seen, seenCount, 16, k, kl)) return false;
      if (CborReader::textEquals(k, kl, "type")) {
        const char* v = nullptr; size_t vl = 0;
        if (!r.readText(v, vl)) return false;
        isPk = CborReader::textEquals(v, vl, "public-key");
      } else if (CborReader::textEquals(k, kl, "id")) {
        if (!r.readBytes(outId.ptr, outId.len)) return false;
      } else if (!r.skipValue()) {
        return false;
      }
    }
    return isPk && outId.ptr && outId.len > 0;
  }

  bool encodeCmCredential(const ResidentKeyRecord& rec, size_t totalCredentials,
                          uint8_t* resp, size_t maxResp, size_t& outRespLen) {
    uint8_t pubX[32] = {0}, pubY[32] = {0};
    if (!crypto_.p256PublicFromPrivate(rec.privKey, pubX, pubY)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    size_t mapFields = (totalCredentials > 0) ? 5U : 4U;
    resp[0] = CTAP2_OK;
    CborWriter w(resp + 1, maxResp - 1);
    w.writeMapHeader(mapFields);

    // 6: user (Canonical: "id" len 2 < "name" len 4 < "displayName" len 11)
    bool hasName = (rec.userName[0] != '\0');
    bool hasDisp = (rec.userDisplayName[0] != '\0');
    size_t uFields = 1U + (hasName ? 1U : 0U) + (hasDisp ? 1U : 0U);
    w.writeUint(6);
    w.writeMapHeader(uFields);
    w.writeText("id"); w.writeBytes(rec.userId, rec.userIdLen);
    if (hasName) { w.writeText("name"); w.writeText(rec.userName); }
    if (hasDisp) { w.writeText("displayName"); w.writeText(rec.userDisplayName); }

    // 7: credentialID descriptor
    w.writeUint(7);
    w.writeMapHeader(2);
    w.writeText("id");   w.writeBytes(rec.credId, FIDO_RK_CRED_ID_LEN);
    w.writeText("type"); w.writeText("public-key");

    // 8: publicKey (COSE ES256)
    w.writeUint(8);
    if (!writeCoseKeyP256(w, COSE_ALG_ES256, pubX, pubY)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    // 9: totalCredentials (only on Begin)
    if (totalCredentials > 0) {
      w.writeUint(9);
      w.writeUint(totalCredentials);
    }

    // 10: credProtect
    w.writeUint(10);
    w.writeUint((rec.credProtect >= 1 && rec.credProtect <= 3) ? rec.credProtect : 1U);

    if (!w.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    outRespLen = 1 + w.length();
    return true;
  }

  bool handleCredMgmt(uint32_t cid, const uint8_t* body, size_t bodyLen,
                      uint8_t* resp, size_t maxResp, size_t& outRespLen,
                      uint32_t nowMs) {
    CborReader r(body, bodyLen);
    size_t mLen = 0;
    if (!r.readMapHeader(mLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);

    uint64_t subCmd = 0;
    bool hasSubCmd = false;
    const uint8_t* rawParams = nullptr;
    size_t rawParamsLen = 0;
    uint64_t pinProto = 0;
    const uint8_t* pinParam = nullptr;
    size_t pinParamLen = 0;

    bool haveCmKey = false;
    uint64_t prevCmKey = 0;
    for (size_t i = 0; i < mLen; ++i) {
      uint64_t key = 0;
      if (!r.readUint(key)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      if (haveCmKey && key <= prevCmKey) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      haveCmKey = true; prevCmKey = key;
      switch (key) {
        case 1:
          if (!r.readUint(subCmd)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          hasSubCmd = true;
          break;
        case 2: {
          size_t startOff = r.offset();
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          size_t endOff = r.offset();
          rawParams = body + startOff;
          rawParamsLen = endOff - startOff;
          break;
        }
        case 3:
          if (!r.readUint(pinProto)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 4:
          if (!r.readBytes(pinParam, pinParamLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        default:
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
      }
    }
    if (r.hasMore() || !hasSubCmd) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);

    // 續傳指令（不須重新驗證 MAC，但綁定起始 cid 與 30s TTL）
    if (subCmd == CM_CMD_ENUMERATE_RPS_NEXT) {
      if (cmRpIdx_ >= cmRpCount_ ||
          static_cast<int32_t>(cmExpiry_ - nowMs) <= 0) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
      }
      if (cid != cmCid_) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
      }
      ResidentKeyRecord rec;
      bool got = store_.getResidentKeyAtSlot(cmRpSlots_[cmRpIdx_++], rec);
      if (!got) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      rec.wipeSecrets();
      resp[0] = CTAP2_OK;
      CborWriter w(resp + 1, maxResp - 1);
      w.writeMapHeader(2);
      w.writeUint(3); w.writeMapHeader(1); w.writeText("id"); w.writeText(rec.rpId);
      w.writeUint(4); w.writeBytes(rec.rpIdHash, 32);
      if (!w.ok()) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      if (cmRpIdx_ >= cmRpCount_) clearCredMgmtState();
      outRespLen = 1 + w.length();
      return true;
    }

    if (subCmd == CM_CMD_ENUMERATE_CREDS_NEXT) {
      if (cmCredIdx_ >= cmCredCount_ ||
          static_cast<int32_t>(cmExpiry_ - nowMs) <= 0) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
      }
      if (cid != cmCid_) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
      }
      ResidentKeyRecord rec;
      bool got = store_.getResidentKeyAtSlot(cmCredSlots_[cmCredIdx_++], rec);
      if (!got) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      bool ok = encodeCmCredential(rec, 0, resp, maxResp, outRespLen);
      rec.wipeSecrets();
      if (!ok || cmCredIdx_ >= cmCredCount_) clearCredMgmtState();
      return ok;
    }

    // 其餘 CM 指令皆須驗證 PERM_CM pinUvAuthParam
    uint8_t authRc = verifyCredMgmtAuth(static_cast<uint8_t>(subCmd), rawParams, rawParamsLen,
                                        pinProto, pinParam, pinParamLen, nowMs);
    if (authRc != CTAP2_OK) return writeStatus(resp, outRespLen, authRc);

    if (subCmd == CM_CMD_GET_CREDS_METADATA) {
      size_t cur = store_.residentKeyCount();
      size_t maxRk = store_.maxResidentKeys();
      size_t rem = (maxRk > cur) ? (maxRk - cur) : 0;
      resp[0] = CTAP2_OK;
      CborWriter w(resp + 1, maxResp - 1);
      w.writeMapHeader(2);
      w.writeUint(1); w.writeUint(cur);
      w.writeUint(2); w.writeUint(rem);
      if (!w.ok()) return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      outRespLen = 1 + w.length();
      return true;
    }

    if (subCmd == CM_CMD_ENUMERATE_RPS_BEGIN) {
      clearCredMgmtState();
      size_t maxRk = store_.maxResidentKeys();
      if (maxRk > FIDO_MAX_CM_SLOTS) maxRk = FIDO_MAX_CM_SLOTS;

      ResidentKeyRecord rec, prev;
      for (size_t s = 0; s < maxRk; ++s) {
        if (!store_.getResidentKeyAtSlot(s, rec)) continue;
        rec.wipeSecrets();
        bool dup = false;
        for (size_t j = 0; j < cmRpCount_; ++j) {
          if (store_.getResidentKeyAtSlot(cmRpSlots_[j], prev)) {
            prev.wipeSecrets();
            if (memcmp(prev.rpIdHash, rec.rpIdHash, 32) == 0) {
              dup = true;
              break;
            }
          }
        }
        if (!dup && cmRpCount_ < FIDO_MAX_CM_SLOTS) {
          cmRpSlots_[cmRpCount_++] = static_cast<uint8_t>(s);
        }
      }
      if (cmRpCount_ == 0) return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);

      if (!store_.getResidentKeyAtSlot(cmRpSlots_[0], rec)) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      rec.wipeSecrets();
      cmRpIdx_ = 1;
      cmCid_ = cid;
      cmExpiry_ = nowMs + CM_ENUM_TTL_MS;
      resp[0] = CTAP2_OK;
      CborWriter w(resp + 1, maxResp - 1);
      w.writeMapHeader(3);
      w.writeUint(3); w.writeMapHeader(1); w.writeText("id"); w.writeText(rec.rpId);
      w.writeUint(4); w.writeBytes(rec.rpIdHash, 32);
      w.writeUint(5); w.writeUint(cmRpCount_);
      if (!w.ok()) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      if (cmRpCount_ <= 1) clearCredMgmtState();
      outRespLen = 1 + w.length();
      return true;
    }

    if (subCmd == CM_CMD_ENUMERATE_CREDS_BEGIN) {
      if (!rawParams || rawParamsLen == 0) return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
      CborReader pr(rawParams, rawParamsLen);
      size_t pm = 0;
      if (!pr.readMapHeader(pm)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      const uint8_t* rpHash = nullptr; size_t rpHashLen = 0;
      bool havePk = false; uint64_t prevPk = 0;
      for (size_t i = 0; i < pm; ++i) {
        uint64_t pk = 0;
        if (!pr.readUint(pk)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        if (havePk && pk <= prevPk) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        havePk = true; prevPk = pk;
        if (pk == 1) {
          if (!pr.readBytes(rpHash, rpHashLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        } else if (!pr.skipValue()) {
          return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        }
      }
      if (!rpHash || rpHashLen != 32) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
      if (pinTokenHasRp_ && !skey::ctEqual(pinTokenRpHash_, rpHash, 32)) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_AUTH_INVALID);
      }

      clearCredMgmtState();
      size_t maxRk = store_.maxResidentKeys();
      if (maxRk > FIDO_MAX_CM_SLOTS) maxRk = FIDO_MAX_CM_SLOTS;
      ResidentKeyRecord rec;
      for (size_t s = 0; s < maxRk; ++s) {
        if (!store_.getResidentKeyAtSlot(s, rec)) continue;
        rec.wipeSecrets();
        if (memcmp(rec.rpIdHash, rpHash, 32) == 0 && cmCredCount_ < FIDO_MAX_CM_SLOTS) {
          cmCredSlots_[cmCredCount_++] = static_cast<uint8_t>(s);
        }
      }
      if (cmCredCount_ == 0) return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
      if (!store_.getResidentKeyAtSlot(cmCredSlots_[0], rec)) {
        clearCredMgmtState();
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
      cmCredIdx_ = 1;
      cmCid_ = cid;
      cmExpiry_ = nowMs + CM_ENUM_TTL_MS;
      bool ok = encodeCmCredential(rec, cmCredCount_, resp, maxResp, outRespLen);
      rec.wipeSecrets();
      if (!ok || cmCredCount_ <= 1) clearCredMgmtState();
      return ok;
    }

    if (subCmd == CM_CMD_DELETE_CREDENTIAL) {
      if (!rawParams || rawParamsLen == 0) return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
      CborReader pr(rawParams, rawParamsLen);
      size_t pm = 0;
      if (!pr.readMapHeader(pm)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      Span credId;
      bool havePk = false; uint64_t prevPk = 0;
      for (size_t i = 0; i < pm; ++i) {
        uint64_t pk = 0;
        if (!pr.readUint(pk)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        if (havePk && pk <= prevPk) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        havePk = true; prevPk = pk;
        if (pk == 2) {
          if (!parseCredDescriptorMap(pr, credId)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        } else if (!pr.skipValue()) {
          return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        }
      }
      if (!credId.ptr || credId.len != FIDO_RK_CRED_ID_LEN) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
      }
      clearCredMgmtState();
      return writeStatus(resp, outRespLen,
                         store_.deleteResidentKeyByCredId(credId.ptr, credId.len)
                             ? CTAP2_OK : CTAP2_ERR_NO_CREDENTIALS);
    }

    if (subCmd == CM_CMD_UPDATE_USER_INFO) {
      if (!rawParams || rawParamsLen == 0) return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
      CborReader pr(rawParams, rawParamsLen);
      size_t pm = 0;
      if (!pr.readMapHeader(pm)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      Span credId;
      const uint8_t* userId = nullptr; size_t userIdLen = 0;
      const char* userName = nullptr;  size_t userNameLen = 0;
      const char* userDisp = nullptr;  size_t userDispLen = 0;
      bool hasUser = false;
      bool havePk = false; uint64_t prevPk = 0;
      for (size_t i = 0; i < pm; ++i) {
        uint64_t pk = 0;
        if (!pr.readUint(pk)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        if (havePk && pk <= prevPk) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        havePk = true; prevPk = pk;
        if (pk == 2) {
          if (!parseCredDescriptorMap(pr, credId)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        } else if (pk == 3) {
          hasUser = true;
          size_t um = 0;
          if (!pr.readMapHeader(um)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          Span seen[16]; size_t seenCount = 0;
          for (size_t j = 0; j < um; ++j) {
            const char* uk = nullptr; size_t ukl = 0;
            if (!pr.readText(uk, ukl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (!recordUniqueTextKey(seen, seenCount, 16, uk, ukl)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(uk, ukl, "id")) {
              if (!pr.readBytes(userId, userIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (CborReader::textEquals(uk, ukl, "name")) {
              if (!pr.readText(userName, userNameLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (CborReader::textEquals(uk, ukl, "displayName")) {
              if (!pr.readText(userDisp, userDispLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (!pr.skipValue()) {
              return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
          }
        } else if (!pr.skipValue()) {
          return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
        }
      }
      if (!credId.ptr || !hasUser || !userId || userIdLen == 0 || userIdLen > FIDO_MAX_USER_ID_LEN) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
      }
      if (userNameLen > 64 || userDispLen > 64) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_LENGTH);
      }
      if (!hasNoControlChars(userName, userNameLen) ||
          !hasNoControlChars(userDisp, userDispLen)) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
      }
      char nameBuf[65] = {0}, dispBuf[65] = {0};
      copyTruncated(nameBuf, sizeof(nameBuf), userName, userNameLen);
      copyTruncated(dispBuf, sizeof(dispBuf), userDisp, userDispLen);
      return writeStatus(resp, outRespLen,
                         store_.updateResidentKeyUser(credId.ptr, credId.len,
                                                      userId, static_cast<uint8_t>(userIdLen),
                                                      nameBuf, dispBuf)
                             ? CTAP2_OK : CTAP2_ERR_NO_CREDENTIALS);
    }

    return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_COMMAND);
  }

  // ------------------------------------------------------------
  // 0x07 authenticatorReset（僅開機 10 秒內，絕不刪除密碼／TOTP Vault）
  // ------------------------------------------------------------
  bool handleReset(uint32_t cid, uint8_t* resp, size_t& outRespLen, uint32_t nowMs) {
    if (resetWindowClosed_ || nowMs > RESET_WINDOW_MS) {
      resetWindowClosed_ = true;
      return writeStatus(resp, outRespLen, CTAP2_ERR_NOT_ALLOWED);
    }
    UpResult upRes = prompt_.requestUserPresence(
        cid, UpOp::RESET, "WIPE PASSKEYS?", "Vault stays safe", FIDO_UP_TIMEOUT_MS);
    if (upRes != UpResult::APPROVED) {
      return writeStatus(resp, outRespLen, mapUpError(upRes));
    }
    if (!store_.resetAll()) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }
    onPowerCycle();
    return writeStatus(resp, outRespLen, CTAP2_OK);
  }
};

} // namespace fido
} // namespace skey

#endif // SKEY_FIDO_CTAP2_H
