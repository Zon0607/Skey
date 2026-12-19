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
static constexpr uint8_t CTAP2_ERR_UNSUPPORTED_OPTION    = 0x2B;
static constexpr uint8_t CTAP2_ERR_INVALID_OPTION        = 0x2C;
static constexpr uint8_t CTAP2_ERR_KEEPALIVE_CANCEL      = 0x2D;
static constexpr uint8_t CTAP2_ERR_NO_CREDENTIALS        = 0x2E;
static constexpr uint8_t CTAP2_ERR_PIN_NOT_SET           = 0x35;
static constexpr uint8_t CTAP2_ERR_OTHER                 = 0x7F;

static constexpr int64_t COSE_ALG_ES256 = -7;

// Stateless Credential ID：Ver(1B) || Nonce(12B) || CT(36B) || Tag(16B) = 65B
// Plaintext(36B)：privKey(32B) || flags(1B) || credProtect(1B) || rfu(2B)
// AAD(33B)：rpIdHash(32B) || Ver(1B)
static constexpr uint8_t STATELESS_CRED_VER    = 0x01;
static constexpr size_t  STATELESS_PT_LEN      = 36;
static constexpr size_t  STATELESS_CRED_ID_LEN = 1 + 12 + STATELESS_PT_LEN + 16; // 65

static constexpr size_t   FIDO_MAX_CRED_LIST   = 32;
static constexpr size_t   FIDO_MAX_RP_ID_LEN   = 255;
static constexpr size_t   FIDO_MAX_USER_ID_LEN = 64;
static constexpr uint32_t FIDO_UP_TIMEOUT_MS   = 30000;

// SKey Pro v3 專屬 16-byte AAGUID（"SKeyPro3\x80\x01FIDO2\x00"）
static constexpr uint8_t kSkeyAaguid[16] = {
    0x53, 0x4B, 0x65, 0x79, 0x50, 0x72, 0x6F, 0x33,
    0x80, 0x01, 0x46, 0x49, 0x44, 0x4F, 0x32, 0x00
};

// ============================================================
// 外部介面（儲存與 OLED 使用者確認）
// ============================================================
struct IFidoStore {
  virtual ~IFidoStore() = default;
  virtual bool getMasterSecret(uint8_t out[32]) = 0;
  virtual bool nextSignCount(uint32_t& outCount) = 0;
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
// CTAP2.1 核心引擎（M1 + M2：GetInfo / Selection / Stateless WebAuthn）
// ============================================================
class Ctap2Engine {
public:
  Ctap2Engine(IFidoCrypto& crypto, IFidoStore& store, IFidoUserPrompt& prompt)
      : crypto_(crypto), store_(store), prompt_(prompt) {}

  bool handleCbor(uint32_t cid, const uint8_t* req, size_t reqLen,
                  uint8_t* resp, size_t maxResp, size_t& outRespLen) {
    outRespLen = 0;
    if (!resp || maxResp < 1) return false;
    if (!req || reqLen < 1) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_COMMAND);
    }

    const uint8_t cmd = req[0];
    const uint8_t* body = req + 1;
    const size_t bodyLen = reqLen - 1;

    switch (cmd) {
      case CTAP2_CMD_GET_INFO:
        return handleGetInfo(resp, maxResp, outRespLen);

      case CTAP2_CMD_SELECTION:
        return handleSelection(cid, resp, outRespLen);

      case CTAP2_CMD_MAKE_CREDENTIAL:
        return handleMakeCredential(cid, body, bodyLen, resp, maxResp, outRespLen);

      case CTAP2_CMD_GET_ASSERTION:
        return handleGetAssertion(cid, body, bodyLen, resp, maxResp, outRespLen);

      default:
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_COMMAND);
    }
  }

private:
  struct Span {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
  };

  IFidoCrypto&     crypto_;
  IFidoStore&      store_;
  IFidoUserPrompt& prompt_;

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
    if (src && n > 0) memcpy(dst, src, n);
    dst[n] = '\0';
  }

  static uint8_t mapUpError(UpResult r) {
    return (r == UpResult::CANCELLED) ? CTAP2_ERR_KEEPALIVE_CANCEL
                                      : CTAP2_ERR_OPERATION_DENIED;
  }

  bool deriveWrapKey(uint8_t outKey[32]) {
    uint8_t master[32] = {0};
    bool ok = store_.getMasterSecret(master);
    if (ok) {
      static const uint8_t kInfo[] = "SKeyFIDO-CredWrap-v1";
      ok = crypto_.hkdfSha256(master, sizeof(master), kInfo, sizeof(kInfo) - 1, outKey, 32);
    }
    skey::secureZero(master, sizeof(master));
    return ok;
  }

  bool wrapStatelessCred(const uint8_t wrapKey[32], const uint8_t rpIdHash[32],
                         const uint8_t privKey[32], uint8_t credProtect,
                         uint8_t outCredId[STATELESS_CRED_ID_LEN]) {
    uint8_t nonce[12] = {0};
    if (!crypto_.randomBytes(nonce, sizeof(nonce))) return false;

    uint8_t pt[STATELESS_PT_LEN] = {0};
    memcpy(pt, privKey, 32);
    pt[32] = 0x00;        // flags (reserved)
    pt[33] = credProtect; // credProtect policy (1..3)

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
                           uint8_t outPrivKey[32], uint8_t& outCredProtect) {
    outCredProtect = 1;
    if (!credId || credIdLen != STATELESS_CRED_ID_LEN) return false;
    if (credId[0] != STATELESS_CRED_VER) return false;

    uint8_t aad[33];
    memcpy(aad, rpIdHash, 32);
    aad[32] = STATELESS_CRED_VER;

    uint8_t pt[STATELESS_PT_LEN] = {0};
    bool ok = crypto_.aes256GcmDecrypt(
        wrapKey,
        credId + 1,
        aad, sizeof(aad),
        credId + 1 + 12, STATELESS_PT_LEN,
        credId + 1 + 12 + STATELESS_PT_LEN,
        pt);

    if (ok) {
      memcpy(outPrivKey, pt, 32);
      outCredProtect = pt[33];
    }
    skey::secureZero(pt, sizeof(pt));
    return ok;
  }

  // 解析 PublicKeyCredentialDescriptor 陣列，僅保留 type=="public-key" 的 id span
  static bool parseDescriptorList(CborReader& r, Span* outList, size_t maxItems, size_t& outCount) {
    outCount = 0;
    size_t count = 0;
    if (!r.readArrayHeader(count)) return false;
    for (size_t i = 0; i < count; ++i) {
      size_t mLen = 0;
      if (!r.readMapHeader(mLen)) return false;
      bool isPublicKey = false;
      Span idSpan;
      for (size_t j = 0; j < mLen; ++j) {
        const char* kPtr = nullptr;
        size_t kLen = 0;
        if (!r.readText(kPtr, kLen)) return false;
        if (CborReader::textEquals(kPtr, kLen, "type")) {
          const char* vPtr = nullptr;
          size_t vLen = 0;
          if (!r.readText(vPtr, vLen)) return false;
          isPublicKey = CborReader::textEquals(vPtr, vLen, "public-key");
        } else if (CborReader::textEquals(kPtr, kLen, "id")) {
          if (!r.readBytes(idSpan.ptr, idSpan.len)) return false;
        } else {
          if (!r.skipValue()) return false;
        }
      }
      if (isPublicKey && idSpan.ptr && idSpan.len > 0 && outCount < maxItems) {
        outList[outCount++] = idSpan;
      }
    }
    return true;
  }

  // ------------------------------------------------------------
  // 0x04 authenticatorGetInfo（嚴格 CTAP2 Canonical CBOR 鍵值排序）
  // ------------------------------------------------------------
  bool handleGetInfo(uint8_t* resp, size_t maxResp, size_t& outRespLen) {
    resp[0] = CTAP2_OK;
    CborWriter w(resp + 1, maxResp - 1);
    w.writeMapHeader(9);

    // 1: versions
    w.writeUint(1);
    w.writeArrayHeader(3);
    w.writeText("FIDO_2_0");
    w.writeText("FIDO_2_1_PRE");
    w.writeText("FIDO_2_1");

    // 2: extensions
    w.writeUint(2);
    w.writeArrayHeader(1);
    w.writeText("credProtect");

    // 3: aaguid (16 bytes)
    w.writeUint(3);
    w.writeBytes(kSkeyAaguid, sizeof(kSkeyAaguid));

    // 4: options（Canonical 順序："rk" len 2 < "up" len 2 < "plat" len 4）
    w.writeUint(4);
    w.writeMapHeader(3);
    w.writeText("rk");   w.writeBool(false);
    w.writeText("up");   w.writeBool(true);
    w.writeText("plat"); w.writeBool(false);

    // 5: maxMsgSize
    w.writeUint(5);
    w.writeUint(2048);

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

    // 10: algorithms（Canonical 順序："alg" len 3 < "type" len 4）
    w.writeUint(10);
    w.writeArrayHeader(1);
    w.writeMapHeader(2);
    w.writeText("alg");  w.writeInt(COSE_ALG_ES256);
    w.writeText("type"); w.writeText("public-key");

    if (!w.ok()) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }
    outRespLen = 1 + w.length();
    return true;
  }

  // ------------------------------------------------------------
  // 0x0B authenticatorSelection
  // ------------------------------------------------------------
  bool handleSelection(uint32_t cid, uint8_t* resp, size_t& outRespLen) {
    UpResult r = prompt_.requestUserPresence(cid, UpOp::SELECT, "Select SKey", "", FIDO_UP_TIMEOUT_MS);
    if (r != UpResult::APPROVED) {
      return writeStatus(resp, outRespLen, mapUpError(r));
    }
    return writeStatus(resp, outRespLen, CTAP2_OK);
  }

  // ------------------------------------------------------------
  // 0x01 authenticatorMakeCredential（Stateless ES256 + Packed Self-Attestation）
  // ------------------------------------------------------------
  bool handleMakeCredential(uint32_t cid, const uint8_t* body, size_t bodyLen,
                            uint8_t* resp, size_t maxResp, size_t& outRespLen) {
    CborReader r(body, bodyLen);
    size_t mapLen = 0;
    if (!r.readMapHeader(mapLen)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
    }

    const uint8_t* clientDataHash = nullptr;
    size_t clientDataHashLen = 0;
    const char* rpIdPtr = nullptr;
    size_t rpIdLen = 0;
    const uint8_t* userIdPtr = nullptr;
    size_t userIdLen = 0;
    const char* userNamePtr = nullptr;
    size_t userNameLen = 0;
    const char* userDispPtr = nullptr;
    size_t userDispLen = 0;
    bool hasParams = false;
    bool hasEs256 = false;
    bool hasPinParam = false;
    bool optRk = false;
    bool optUv = false;
    bool optUpInvalid = false;
    uint8_t credProtect = 1;
    Span excludeList[FIDO_MAX_CRED_LIST];
    size_t excludeCount = 0;

    for (size_t i = 0; i < mapLen; ++i) {
      uint64_t key = 0;
      if (!r.readUint(key)) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      }

      switch (key) {
        case 1: // clientDataHash (bstr 32)
          if (!r.readBytes(clientDataHash, clientDataHashLen)) {
            return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;

        case 2: { // rp map
          size_t mLen = 0;
          if (!r.readMapHeader(mLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          for (size_t j = 0; j < mLen; ++j) {
            const char* kPtr = nullptr;
            size_t kLen = 0;
            if (!r.readText(kPtr, kLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(kPtr, kLen, "id")) {
              if (!r.readText(rpIdPtr, rpIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else {
              if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
          }
          break;
        }

        case 3: { // user map
          size_t mLen = 0;
          if (!r.readMapHeader(mLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          for (size_t j = 0; j < mLen; ++j) {
            const char* kPtr = nullptr;
            size_t kLen = 0;
            if (!r.readText(kPtr, kLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(kPtr, kLen, "id")) {
              if (!r.readBytes(userIdPtr, userIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (CborReader::textEquals(kPtr, kLen, "name")) {
              if (!r.readText(userNamePtr, userNameLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else if (CborReader::textEquals(kPtr, kLen, "displayName")) {
              if (!r.readText(userDispPtr, userDispLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            } else {
              if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
          }
          break;
        }

        case 4: { // pubKeyCredParams array
          hasParams = true;
          size_t arrLen = 0;
          if (!r.readArrayHeader(arrLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          for (size_t j = 0; j < arrLen; ++j) {
            size_t pLen = 0;
            if (!r.readMapHeader(pLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            bool isPk = false;
            bool isEs256 = false;
            for (size_t k = 0; k < pLen; ++k) {
              const char* pkPtr = nullptr;
              size_t pkLen = 0;
              if (!r.readText(pkPtr, pkLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
              if (CborReader::textEquals(pkPtr, pkLen, "type")) {
                const char* vPtr = nullptr;
                size_t vLen = 0;
                if (!r.readText(vPtr, vLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                isPk = CborReader::textEquals(vPtr, vLen, "public-key");
              } else if (CborReader::textEquals(pkPtr, pkLen, "alg")) {
                int64_t alg = 0;
                if (!r.readInt(alg)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
                isEs256 = (alg == COSE_ALG_ES256);
              } else {
                if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
              }
            }
            if (isPk && isEs256) hasEs256 = true;
          }
          break;
        }

        case 5: // excludeList
          if (!parseDescriptorList(r, excludeList, FIDO_MAX_CRED_LIST, excludeCount)) {
            return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;

        case 6: { // extensions
          size_t extLen = 0;
          if (!r.readMapHeader(extLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          for (size_t j = 0; j < extLen; ++j) {
            const char* ekPtr = nullptr;
            size_t ekLen = 0;
            if (!r.readText(ekPtr, ekLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            if (CborReader::textEquals(ekPtr, ekLen, "credProtect")) {
              uint64_t pol = 0;
              if (!r.readUint(pol) || pol < 1 || pol > 3) {
                return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_PARAMETER);
              }
              credProtect = static_cast<uint8_t>(pol);
            } else {
              if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
          }
          break;
        }

        case 7: { // options
          size_t optLen = 0;
          if (!r.readMapHeader(optLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          for (size_t j = 0; j < optLen; ++j) {
            const char* okPtr = nullptr;
            size_t okLen = 0;
            bool val = false;
            if (!r.readText(okPtr, okLen) || !r.readBool(val)) {
              return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
            if (CborReader::textEquals(okPtr, okLen, "rk")) {
              optRk = val;
            } else if (CborReader::textEquals(okPtr, okLen, "uv")) {
              optUv = val;
            } else if (CborReader::textEquals(okPtr, okLen, "up")) {
              optUpInvalid = true; // CTAP2.1 §6.1: MakeCredential 不可指定 options.up
            } else {
              return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_OPTION);
            }
          }
          break;
        }

        case 8: // pinUvAuthParam
        case 9: // pinUvAuthProtocol
          hasPinParam = true;
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;

        default:
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
      }
    }

    if (r.hasMore()) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
    }
    if (!clientDataHash || !rpIdPtr || !userIdPtr || !hasParams) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
    }
    if (clientDataHashLen != 32 || rpIdLen == 0 || rpIdLen > FIDO_MAX_RP_ID_LEN ||
        userIdLen == 0 || userIdLen > FIDO_MAX_USER_ID_LEN) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_LENGTH);
    }
    if (optUpInvalid) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_OPTION);
    }
    if (optRk || optUv) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_OPTION);
    }
    if (hasPinParam) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_NOT_SET);
    }
    if (!hasEs256) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_ALGORITHM);
    }

    uint8_t rpIdHash[32] = {0};
    if (!crypto_.sha256(reinterpret_cast<const uint8_t*>(rpIdPtr), rpIdLen, rpIdHash)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    char rpLabel[65];
    char userLabel[65];
    copyTruncated(rpLabel, sizeof(rpLabel), rpIdPtr, rpIdLen);
    if (userDispPtr && userDispLen > 0) {
      copyTruncated(userLabel, sizeof(userLabel), userDispPtr, userDispLen);
    } else {
      copyTruncated(userLabel, sizeof(userLabel), userNamePtr, userNameLen);
    }

    // CTAP2.1 §6.1：必須先取得使用者確認（UP），再回報 excludeList 命中錯誤
    UpResult upRes = prompt_.requestUserPresence(
        cid, UpOp::REGISTER, rpLabel, userLabel, FIDO_UP_TIMEOUT_MS);
    if (upRes != UpResult::APPROVED) {
      return writeStatus(resp, outRespLen, mapUpError(upRes));
    }

    uint8_t wrapKey[32] = {0};
    if (!deriveWrapKey(wrapKey)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    for (size_t i = 0; i < excludeCount; ++i) {
      uint8_t tmpPriv[32] = {0};
      uint8_t tmpProt = 0;
      bool matched = unwrapStatelessCred(
          wrapKey, rpIdHash, excludeList[i].ptr, excludeList[i].len, tmpPriv, tmpProt);
      skey::secureZero(tmpPriv, sizeof(tmpPriv));
      if (matched) {
        skey::secureZero(wrapKey, sizeof(wrapKey));
        return writeStatus(resp, outRespLen, CTAP2_ERR_CREDENTIAL_EXCLUDED);
      }
    }

    uint8_t privKey[32] = {0};
    uint8_t pubX[32] = {0};
    uint8_t pubY[32] = {0};
    uint8_t credId[STATELESS_CRED_ID_LEN] = {0};
    bool ok = crypto_.p256GenerateKeyPair(privKey, pubX, pubY) &&
              wrapStatelessCred(wrapKey, rpIdHash, privKey, credProtect, credId);
    skey::secureZero(wrapKey, sizeof(wrapKey));
    if (!ok) {
      skey::secureZero(privKey, sizeof(privKey));
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    // COSE_Key（Canonical 順序：1, 3, -1, -2, -3 -> bytes 0x01, 0x03, 0x20, 0x21, 0x22）
    uint8_t coseBuf[96] = {0};
    CborWriter cw(coseBuf, sizeof(coseBuf));
    cw.writeMapHeader(5);
    cw.writeInt(1);  cw.writeInt(2);               // kty: EC2
    cw.writeInt(3);  cw.writeInt(COSE_ALG_ES256);  // alg: ES256 (-7)
    cw.writeInt(-1); cw.writeInt(1);               // crv: P-256
    cw.writeInt(-2); cw.writeBytes(pubX, 32);      // x
    cw.writeInt(-3); cw.writeBytes(pubY, 32);      // y
    if (!cw.ok()) {
      skey::secureZero(privKey, sizeof(privKey));
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    // authData: rpIdHash(32) || flags(0x41 = UP|AT) || signCount(4B=0) || aaguid(16) || credIdLen(2) || credId(65) || coseKey
    uint8_t authData[32 + 1 + 4 + 16 + 2 + STATELESS_CRED_ID_LEN + 96] = {0};
    size_t adLen = 0;
    memcpy(authData + adLen, rpIdHash, 32); adLen += 32;
    authData[adLen++] = 0x41; // UP (0x01) | AT (0x40)
    writeBe32(authData + adLen, 0); adLen += 4;
    memcpy(authData + adLen, kSkeyAaguid, sizeof(kSkeyAaguid)); adLen += sizeof(kSkeyAaguid);
    authData[adLen++] = static_cast<uint8_t>((STATELESS_CRED_ID_LEN >> 8) & 0xFFU);
    authData[adLen++] = static_cast<uint8_t>(STATELESS_CRED_ID_LEN & 0xFFU);
    memcpy(authData + adLen, credId, STATELESS_CRED_ID_LEN); adLen += STATELESS_CRED_ID_LEN;
    memcpy(authData + adLen, coseBuf, cw.length()); adLen += cw.length();

    // sig = ECDSA_P256(SHA-256(authData || clientDataHash))
    uint8_t sigInput[sizeof(authData) + 32];
    memcpy(sigInput, authData, adLen);
    memcpy(sigInput + adLen, clientDataHash, 32);
    uint8_t sigHash[32] = {0};
    uint8_t derSig[80] = {0};
    size_t derSigLen = 0;
    ok = crypto_.sha256(sigInput, adLen + 32, sigHash) &&
         crypto_.p256EcdsaSignDer(privKey, sigHash, derSig, sizeof(derSig), derSigLen);
    skey::secureZero(privKey, sizeof(privKey));
    if (!ok) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    resp[0] = CTAP2_OK;
    CborWriter w(resp + 1, maxResp - 1);
    w.writeMapHeader(3);
    w.writeUint(1); w.writeText("packed");
    w.writeUint(2); w.writeBytes(authData, adLen);
    w.writeUint(3);
    w.writeMapHeader(2);
    w.writeText("alg"); w.writeInt(COSE_ALG_ES256);
    w.writeText("sig"); w.writeBytes(derSig, derSigLen);
    if (!w.ok()) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }
    outRespLen = 1 + w.length();
    return true;
  }

  // ------------------------------------------------------------
  // 0x02 authenticatorGetAssertion（Stateless ES256）
  // ------------------------------------------------------------
  bool handleGetAssertion(uint32_t cid, const uint8_t* body, size_t bodyLen,
                          uint8_t* resp, size_t maxResp, size_t& outRespLen) {
    CborReader r(body, bodyLen);
    size_t mapLen = 0;
    if (!r.readMapHeader(mapLen)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
    }

    const char* rpIdPtr = nullptr;
    size_t rpIdLen = 0;
    const uint8_t* clientDataHash = nullptr;
    size_t clientDataHashLen = 0;
    bool optUp = true;
    bool optUv = false;
    bool hasPinParam = false;
    Span allowList[FIDO_MAX_CRED_LIST];
    size_t allowCount = 0;

    for (size_t i = 0; i < mapLen; ++i) {
      uint64_t key = 0;
      if (!r.readUint(key)) {
        return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
      }
      switch (key) {
        case 1: // rpId
          if (!r.readText(rpIdPtr, rpIdLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 2: // clientDataHash
          if (!r.readBytes(clientDataHash, clientDataHashLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 3: // allowList
          if (!parseDescriptorList(r, allowList, FIDO_MAX_CRED_LIST, allowCount)) {
            return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          }
          break;
        case 4: // extensions
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        case 5: { // options
          size_t optLen = 0;
          if (!r.readMapHeader(optLen)) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          for (size_t j = 0; j < optLen; ++j) {
            const char* okPtr = nullptr;
            size_t okLen = 0;
            bool val = false;
            if (!r.readText(okPtr, okLen) || !r.readBool(val)) {
              return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
            }
            if (CborReader::textEquals(okPtr, okLen, "up")) {
              optUp = val;
            } else if (CborReader::textEquals(okPtr, okLen, "uv")) {
              optUv = val;
            } else {
              return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_OPTION);
            }
          }
          break;
        }
        case 6: // pinUvAuthParam
        case 7: // pinUvAuthProtocol
          hasPinParam = true;
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
        default:
          if (!r.skipValue()) return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
          break;
      }
    }

    if (r.hasMore()) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_CBOR);
    }
    if (!rpIdPtr || !clientDataHash) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_MISSING_PARAMETER);
    }
    if (rpIdLen == 0 || rpIdLen > FIDO_MAX_RP_ID_LEN || clientDataHashLen != 32) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_INVALID_LENGTH);
    }
    if (optUv) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_UNSUPPORTED_OPTION);
    }
    if (hasPinParam) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_PIN_NOT_SET);
    }
    if (allowCount == 0) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
    }

    uint8_t rpIdHash[32] = {0};
    uint8_t wrapKey[32] = {0};
    if (!crypto_.sha256(reinterpret_cast<const uint8_t*>(rpIdPtr), rpIdLen, rpIdHash) ||
        !deriveWrapKey(wrapKey)) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    uint8_t privKey[32] = {0};
    uint8_t credProtect = 1;
    Span matchedCred;
    bool found = false;
    for (size_t i = 0; i < allowCount; ++i) {
      if (unwrapStatelessCred(wrapKey, rpIdHash, allowList[i].ptr, allowList[i].len,
                              privKey, credProtect)) {
        matchedCred = allowList[i];
        found = true;
        break;
      }
    }
    skey::secureZero(wrapKey, sizeof(wrapKey));

    if (!found) {
      skey::secureZero(privKey, sizeof(privKey));
      return writeStatus(resp, outRespLen, CTAP2_ERR_NO_CREDENTIALS);
    }

    if (optUp) {
      char rpLabel[65];
      copyTruncated(rpLabel, sizeof(rpLabel), rpIdPtr, rpIdLen);
      UpResult upRes = prompt_.requestUserPresence(
          cid, UpOp::SIGN_IN, rpLabel, "", FIDO_UP_TIMEOUT_MS);
      if (upRes != UpResult::APPROVED) {
        skey::secureZero(privKey, sizeof(privKey));
        return writeStatus(resp, outRespLen, mapUpError(upRes));
      }
    }

    uint32_t signCount = 0;
    if (optUp) {
      if (!store_.nextSignCount(signCount)) {
        skey::secureZero(privKey, sizeof(privKey));
        return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
      }
    }

    // authData (37 bytes): rpIdHash(32) || flags(1) || signCount(4B BE)
    uint8_t authData[37] = {0};
    memcpy(authData, rpIdHash, 32);
    authData[32] = optUp ? 0x01 : 0x00;
    writeBe32(authData + 33, signCount);

    uint8_t sigInput[sizeof(authData) + 32];
    memcpy(sigInput, authData, sizeof(authData));
    memcpy(sigInput + sizeof(authData), clientDataHash, 32);
    uint8_t sigHash[32] = {0};
    uint8_t derSig[80] = {0};
    size_t derSigLen = 0;
    bool ok = crypto_.sha256(sigInput, sizeof(sigInput), sigHash) &&
              crypto_.p256EcdsaSignDer(privKey, sigHash, derSig, sizeof(derSig), derSigLen);
    skey::secureZero(privKey, sizeof(privKey));
    if (!ok) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }

    // Canonical response map: {1: {"id": credId, "type": "public-key"}, 2: authData, 3: derSig}
    resp[0] = CTAP2_OK;
    CborWriter w(resp + 1, maxResp - 1);
    w.writeMapHeader(3);
    w.writeUint(1);
    w.writeMapHeader(2);
    w.writeText("id");   w.writeBytes(matchedCred.ptr, matchedCred.len);
    w.writeText("type"); w.writeText("public-key");
    w.writeUint(2); w.writeBytes(authData, sizeof(authData));
    w.writeUint(3); w.writeBytes(derSig, derSigLen);
    if (!w.ok()) {
      return writeStatus(resp, outRespLen, CTAP2_ERR_OTHER);
    }
    outRespLen = 1 + w.length();
    return true;
  }
};

} // namespace fido
} // namespace skey

#endif // SKEY_FIDO_CTAP2_H
