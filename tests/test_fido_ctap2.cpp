// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <vector>

#include "fido/cbor.h"
#include "fido/ctap2.h"
#include "fido/ctaphid.h"
#include "fido/fido_crypto.h"

using namespace skey::fido;

static uint32_t g_rngState = 0xC0FFEE42UL;
static void testRandom(uint8_t* out, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    g_rngState ^= g_rngState << 13;
    g_rngState ^= g_rngState >> 17;
    g_rngState ^= g_rngState << 5;
    out[i] = static_cast<uint8_t>((g_rngState >> 24) & 0xFFU);
  }
}

struct MockStore : IFidoStore {
  uint8_t secret[32];
  uint32_t counter = 0;
  BackupPolicy policy = BackupPolicy::HARDWARE_BOUND;
  bool pinSet = false;
  uint8_t pinHash[32] = {0};
  uint8_t retries = PIN_MAX_RETRIES;
  size_t maxRk = 8;
  bool failSetPinRetries = false;
  int failSetPinRetriesOnVal = -1;
  std::vector<ResidentKeyRecord> rks;

  MockStore() {
    for (size_t i = 0; i < 32; ++i) secret[i] = static_cast<uint8_t>(0xA0 + i);
  }
  bool getMasterSecret(uint8_t out[32]) override {
    memcpy(out, secret, 32);
    return true;
  }
  bool nextSignCount(uint32_t& outCount) override {
    outCount = ++counter;
    return true;
  }
  BackupPolicy getBackupPolicy() const override { return policy; }

  bool hasPin() const override { return pinSet; }
  bool getPinHashRecord(uint8_t outHash[32]) const override {
    if (!pinSet) return false;
    memcpy(outHash, pinHash, 32);
    return true;
  }
  bool setPinHashRecord(const uint8_t hash[32], uint8_t r) override {
    memcpy(pinHash, hash, 32);
    retries = r;
    pinSet = true;
    return true;
  }
  uint8_t getPinRetries() const override { return retries; }
  bool setPinRetries(uint8_t r) override {
    if (failSetPinRetries || (failSetPinRetriesOnVal >= 0 && r == static_cast<uint8_t>(failSetPinRetriesOnVal))) return false;
    retries = r;
    return true;
  }

  size_t residentKeyCount() const override { return rks.size(); }
  size_t maxResidentKeys() const override { return maxRk; }
  bool putResidentKey(const ResidentKeyRecord& rec) override {
    for (auto& existing : rks) {
      if (memcmp(existing.rpIdHash, rec.rpIdHash, 32) == 0 &&
          existing.userIdLen == rec.userIdLen &&
          memcmp(existing.userId, rec.userId, rec.userIdLen) == 0) {
        existing = rec;
        return true;
      }
    }
    if (rks.size() >= maxResidentKeys()) return false;
    rks.push_back(rec);
    return true;
  }
  bool findResidentKeyByCredId(const uint8_t rpIdHash[32],
                               const uint8_t* credId, size_t credIdLen,
                               ResidentKeyRecord& outRec) override {
    if (credIdLen != FIDO_RK_CRED_ID_LEN) return false;
    for (const auto& rk : rks) {
      if (memcmp(rk.rpIdHash, rpIdHash, 32) == 0 &&
          memcmp(rk.credId, credId, FIDO_RK_CRED_ID_LEN) == 0) {
        outRec = rk;
        return true;
      }
    }
    return false;
  }
  size_t findResidentKeysByRp(const uint8_t rpIdHash[32],
                              ResidentKeyRecord* outList, size_t maxOut) override {
    size_t n = 0;
    for (const auto& rk : rks) {
      if (memcmp(rk.rpIdHash, rpIdHash, 32) == 0 && n < maxOut) {
        outList[n++] = rk;
      }
    }
    return n;
  }
  bool getResidentKeyAtSlot(size_t slot, ResidentKeyRecord& outRec) override {
    if (slot >= rks.size()) return false;
    outRec = rks[slot];
    return true;
  }
  bool deleteResidentKeyByCredId(const uint8_t* credId, size_t credIdLen) override {
    if (!credId || credIdLen != FIDO_RK_CRED_ID_LEN) return false;
    for (auto it = rks.begin(); it != rks.end(); ++it) {
      if (memcmp(it->credId, credId, FIDO_RK_CRED_ID_LEN) == 0) {
        rks.erase(it);
        return true;
      }
    }
    return false;
  }
  bool updateResidentKeyUser(const uint8_t* credId, size_t credIdLen,
                             const uint8_t* userId, uint8_t userIdLen,
                             const char* userName, const char* userDisp) override {
    if (!credId || credIdLen != FIDO_RK_CRED_ID_LEN || !userId || userIdLen == 0 || userIdLen > 64) {
      return false;
    }
    for (auto& rk : rks) {
      if (memcmp(rk.credId, credId, FIDO_RK_CRED_ID_LEN) == 0) {
        if (rk.userIdLen != userIdLen || memcmp(rk.userId, userId, userIdLen) != 0) {
          return false;
        }
        memset(rk.userName, 0, sizeof(rk.userName));
        if (userName) strncpy(rk.userName, userName, sizeof(rk.userName) - 1);
        memset(rk.userDisplayName, 0, sizeof(rk.userDisplayName));
        if (userDisp) strncpy(rk.userDisplayName, userDisp, sizeof(rk.userDisplayName) - 1);
        return true;
      }
    }
    return false;
  }
  bool resetAll() override {
    for (size_t i = 0; i < 32; ++i) secret[i] ^= 0x5A;
    counter = 0;
    pinSet = false;
    memset(pinHash, 0, sizeof(pinHash));
    retries = PIN_MAX_RETRIES;
    rks.clear();
    return true;
  }
};

struct MockPrompt : IFidoUserPrompt {
  UpResult nextResult = UpResult::APPROVED;
  int callCount = 0;
  UpOp lastOp = UpOp::REGISTER;
  char lastRp[65] = {0};
  char lastUser[65] = {0};
  UpResult requestUserPresence(uint32_t, UpOp op, const char* rpId,
                               const char* userName, uint32_t) override {
    callCount++;
    lastOp = op;
    strncpy(lastRp, rpId ? rpId : "", sizeof(lastRp) - 1);
    strncpy(lastUser, userName ? userName : "", sizeof(lastUser) - 1);
    return nextResult;
  }
};

struct HidMockCtx {
  std::vector<std::vector<uint8_t>> tx;
  Ctap2Engine* engine = nullptr;
};
static bool hidSend(const uint8_t pkt[CTAPHID_PACKET_SIZE], void* raw) {
  static_cast<HidMockCtx*>(raw)->tx.emplace_back(pkt, pkt + CTAPHID_PACKET_SIZE);
  return true;
}
static bool hidCbor(uint32_t cid, const uint8_t* req, size_t reqLen,
                    uint8_t* resp, size_t maxResp, size_t& outRespLen, void* raw) {
  return static_cast<HidMockCtx*>(raw)->engine->handleCbor(
      cid, req, reqLen, resp, maxResp, outRespLen, 100);
}

static void printHex(const char* label, const uint8_t* data, size_t len) {
  printf("%s=", label);
  for (size_t i = 0; i < len; ++i) printf("%02x", data[i]);
  printf("\n");
}

// ------------------------------------------------------------
// Host-side ClientPIN helper (Protocol 1 & Protocol 2)
// ------------------------------------------------------------
struct HostPinSession {
  uint8_t proto = 2;
  uint8_t priv[32] = {0}, pubX[32] = {0}, pubY[32] = {0};
  uint8_t hmacKey[32] = {0}, aesKey[32] = {0};
  uint8_t token[32] = {0};

  void negotiate(MbedTlsFidoCrypto& crypto, Ctap2Engine& engine, uint8_t p) {
    proto = p;
    assert(crypto.p256GenerateKeyPair(priv, pubX, pubY));
    uint8_t reqBuf[64], resp[256];
    CborWriter w(reqBuf, sizeof(reqBuf));
    w.writeMapHeader(2);
    w.writeUint(1); w.writeUint(proto);
    w.writeUint(2); w.writeUint(PIN_CMD_GET_KEY_AGREEMENT);
    std::vector<uint8_t> req = {CTAP2_CMD_CLIENT_PIN};
    req.insert(req.end(), reqBuf, reqBuf + w.length());
    size_t respLen = 0;
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, 500));
    assert(resp[0] == CTAP2_OK);

    CborReader r(resp + 1, respLen - 1);
    size_t m = 0; assert(r.readMapHeader(m) && m == 1);
    uint64_t k = 0; assert(r.readUint(k) && k == 1);
    size_t cm = 0; assert(r.readMapHeader(cm) && cm == 5);
    uint8_t devX[32] = {0}, devY[32] = {0};
    for (size_t i = 0; i < cm; ++i) {
      int64_t ck = 0; assert(r.readInt(ck));
      if (ck == -2) { const uint8_t* ptr; size_t l; assert(r.readBytes(ptr, l) && l == 32); memcpy(devX, ptr, 32); }
      else if (ck == -3) { const uint8_t* ptr; size_t l; assert(r.readBytes(ptr, l) && l == 32); memcpy(devY, ptr, 32); }
      else assert(r.skipValue());
    }
    uint8_t z[32] = {0};
    assert(crypto.p256EcdhSharedSecret(priv, devX, devY, z));
    if (proto == 1) {
      assert(crypto.sha256(z, 32, hmacKey));
      memcpy(aesKey, hmacKey, 32);
    } else {
      assert(crypto.hkdfSha256(z, 32, (const uint8_t*)"CTAP2 HMAC key", 14, hmacKey, 32));
      assert(crypto.hkdfSha256(z, 32, (const uint8_t*)"CTAP2 AES key", 13, aesKey, 32));
    }
  }

  std::vector<uint8_t> enc(MbedTlsFidoCrypto& crypto, const uint8_t* pt, size_t len) {
    std::vector<uint8_t> out;
    if (proto == 1) {
      uint8_t zeroIv[16] = {0};
      out.resize(len);
      assert(crypto.aes256CbcEncryptNoPad(aesKey, zeroIv, pt, len, out.data()));
    } else {
      uint8_t iv[16]; testRandom(iv, 16);
      out.resize(16 + len);
      memcpy(out.data(), iv, 16);
      assert(crypto.aes256CbcEncryptNoPad(aesKey, iv, pt, len, out.data() + 16));
    }
    return out;
  }

  std::vector<uint8_t> dec(MbedTlsFidoCrypto& crypto, const uint8_t* ct, size_t len) {
    std::vector<uint8_t> out;
    if (proto == 1) {
      uint8_t zeroIv[16] = {0};
      out.resize(len);
      assert(crypto.aes256CbcDecryptNoPad(aesKey, zeroIv, ct, len, out.data()));
    } else {
      out.resize(len - 16);
      assert(crypto.aes256CbcDecryptNoPad(aesKey, ct, ct + 16, len - 16, out.data()));
    }
    return out;
  }

  std::vector<uint8_t> mac(MbedTlsFidoCrypto& crypto, const uint8_t key[32],
                           const uint8_t* msg, size_t len) {
    uint8_t full[32];
    assert(crypto.hmacSha256(key, 32, msg, len, full));
    size_t outLen = (proto == 1) ? 16 : 32;
    return std::vector<uint8_t>(full, full + outLen);
  }

  void writeHostCoseKey(CborWriter& w) {
    w.writeMapHeader(5);
    w.writeInt(1); w.writeInt(2);
    w.writeInt(3); w.writeInt(COSE_ALG_ECDH_HKDF);
    w.writeInt(-1); w.writeInt(1);
    w.writeInt(-2); w.writeBytes(pubX, 32);
    w.writeInt(-3); w.writeBytes(pubY, 32);
  }

  uint8_t setPin(MbedTlsFidoCrypto& crypto, Ctap2Engine& engine, const char* pin, uint32_t nowMs = 500) {
    uint8_t padded[64] = {0};
    memcpy(padded, pin, strlen(pin));
    auto newPinEnc = enc(crypto, padded, 64);
    auto auth = mac(crypto, hmacKey, newPinEnc.data(), newPinEnc.size());
    uint8_t buf[256], resp[64];
    CborWriter w(buf, sizeof(buf));
    w.writeMapHeader(5);
    w.writeUint(1); w.writeUint(proto);
    w.writeUint(2); w.writeUint(PIN_CMD_SET_PIN);
    w.writeUint(3); writeHostCoseKey(w);
    w.writeUint(4); w.writeBytes(auth.data(), auth.size());
    w.writeUint(5); w.writeBytes(newPinEnc.data(), newPinEnc.size());
    std::vector<uint8_t> req = {CTAP2_CMD_CLIENT_PIN};
    req.insert(req.end(), buf, buf + w.length());
    size_t respLen = 0;
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, nowMs));
    return resp[0];
  }

  uint8_t changePin(MbedTlsFidoCrypto& crypto, Ctap2Engine& engine,
                    const char* oldPin, const char* newPin, uint32_t nowMs = 500) {
    uint8_t padded[64] = {0};
    memcpy(padded, newPin, strlen(newPin));
    uint8_t oldDigest[32] = {0};
    assert(crypto.sha256(reinterpret_cast<const uint8_t*>(oldPin), strlen(oldPin), oldDigest));
    auto newPinEnc = enc(crypto, padded, 64);
    auto pinHashEnc = enc(crypto, oldDigest, 16);
    std::vector<uint8_t> msg = newPinEnc;
    msg.insert(msg.end(), pinHashEnc.begin(), pinHashEnc.end());
    auto auth = mac(crypto, hmacKey, msg.data(), msg.size());
    uint8_t buf[384], resp[64];
    CborWriter w(buf, sizeof(buf));
    w.writeMapHeader(6);
    w.writeUint(1); w.writeUint(proto);
    w.writeUint(2); w.writeUint(PIN_CMD_CHANGE_PIN);
    w.writeUint(3); writeHostCoseKey(w);
    w.writeUint(4); w.writeBytes(auth.data(), auth.size());
    w.writeUint(5); w.writeBytes(newPinEnc.data(), newPinEnc.size());
    w.writeUint(6); w.writeBytes(pinHashEnc.data(), pinHashEnc.size());
    std::vector<uint8_t> req = {CTAP2_CMD_CLIENT_PIN};
    req.insert(req.end(), buf, buf + w.length());
    size_t respLen = 0;
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, nowMs));
    return resp[0];
  }

  uint8_t getToken(MbedTlsFidoCrypto& crypto, Ctap2Engine& engine,
                   const char* pin, uint64_t perms = 0, const char* rpId = nullptr,
                   uint32_t nowMs = 500) {
    uint8_t digest[32] = {0};
    assert(crypto.sha256(reinterpret_cast<const uint8_t*>(pin), strlen(pin), digest));
    auto pinHashEnc = enc(crypto, digest, 16);
    uint8_t buf[256], resp[128];
    CborWriter w(buf, sizeof(buf));
    bool withPerms = (perms != 0);
    size_t fields = withPerms ? (rpId ? 6 : 5) : 4;
    w.writeMapHeader(fields);
    w.writeUint(1); w.writeUint(proto);
    w.writeUint(2); w.writeUint(withPerms ? PIN_CMD_GET_TOKEN_WITH_PERMS : PIN_CMD_GET_PIN_TOKEN);
    w.writeUint(3); writeHostCoseKey(w);
    w.writeUint(6); w.writeBytes(pinHashEnc.data(), pinHashEnc.size());
    if (withPerms) {
      w.writeUint(9); w.writeUint(perms);
      if (rpId) { w.writeUint(10); w.writeText(rpId); }
    }
    std::vector<uint8_t> req = {CTAP2_CMD_CLIENT_PIN};
    req.insert(req.end(), buf, buf + w.length());
    size_t respLen = 0;
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, nowMs));
    if (resp[0] == CTAP2_OK) {
      CborReader r(resp + 1, respLen - 1);
      size_t m = 0; assert(r.readMapHeader(m) && m == 1);
      uint64_t k = 0; assert(r.readUint(k) && k == 2);
      const uint8_t* ptr; size_t l; assert(r.readBytes(ptr, l));
      auto pt = dec(crypto, ptr, l);
      assert(pt.size() == 32);
      memcpy(token, pt.data(), 32);
    }
    return resp[0];
  }
};

static std::vector<uint8_t> buildMakeCredReq(const char* rpId,
                                             const uint8_t clientDataHash[32],
                                             const uint8_t* userId, size_t userIdLen,
                                             const char* userName,
                                             bool rk = false,
                                             const uint8_t* excludeCredId = nullptr,
                                             size_t excludeLen = 0,
                                             const std::vector<uint8_t>* pinParam = nullptr,
                                             uint8_t pinProto = 2,
                                             uint8_t credProtect = 0,
                                             int64_t alg = -7,
                                             bool includeOptionsUp = false,
                                             bool extHmacSecret = false) {
  uint8_t buf[640];
  CborWriter w(buf, sizeof(buf));
  size_t fields = 4;
  if (excludeCredId) fields++;
  if (credProtect > 0 || extHmacSecret) fields++;
  if (rk || includeOptionsUp) fields++;
  if (pinParam) fields += 2;

  w.writeMapHeader(fields);
  w.writeUint(1); w.writeBytes(clientDataHash, 32);
  w.writeUint(2); w.writeMapHeader(1);
    w.writeText("id"); w.writeText(rpId);
  w.writeUint(3); w.writeMapHeader(2);
    w.writeText("id"); w.writeBytes(userId, userIdLen);
    w.writeText("name"); w.writeText(userName);
  w.writeUint(4); w.writeArrayHeader(1);
    w.writeMapHeader(2);
    w.writeText("alg"); w.writeInt(alg);
    w.writeText("type"); w.writeText("public-key");
  if (excludeCredId) {
    w.writeUint(5); w.writeArrayHeader(1);
    w.writeMapHeader(2);
    w.writeText("id"); w.writeBytes(excludeCredId, excludeLen);
    w.writeText("type"); w.writeText("public-key");
  }
  if (credProtect > 0 || extHmacSecret) {
    size_t ec = (credProtect > 0 ? 1U : 0U) + (extHmacSecret ? 1U : 0U);
    w.writeUint(6); w.writeMapHeader(ec);
    if (credProtect > 0) { w.writeText("credProtect"); w.writeUint(credProtect); }
    if (extHmacSecret)   { w.writeText("hmac-secret"); w.writeBool(true); }
  }
  if (rk || includeOptionsUp) {
    w.writeUint(7); w.writeMapHeader(1);
    if (rk) { w.writeText("rk"); w.writeBool(true); }
    else    { w.writeText("up"); w.writeBool(true); }
  }
  if (pinParam) {
    w.writeUint(8); w.writeBytes(pinParam->data(), pinParam->size());
    w.writeUint(9); w.writeUint(pinProto);
  }
  assert(w.ok());
  std::vector<uint8_t> out = {CTAP2_CMD_MAKE_CREDENTIAL};
  out.insert(out.end(), buf, buf + w.length());
  return out;
}

static std::vector<uint8_t> buildGetAssertionReq(const char* rpId,
                                               const uint8_t clientDataHash[32],
                                               const uint8_t* credId,
                                               size_t credLen,
                                               bool hasOptions = false,
                                               bool optUp = true,
                                               const std::vector<uint8_t>* pinParam = nullptr,
                                               uint8_t pinProto = 2) {
  uint8_t buf[512];
  CborWriter w(buf, sizeof(buf));
  size_t fields = credId ? 3 : 2;
  if (hasOptions) fields++;
  if (pinParam) fields += 2;
  w.writeMapHeader(fields);
  w.writeUint(1); w.writeText(rpId);
  w.writeUint(2); w.writeBytes(clientDataHash, 32);
  if (credId) {
    w.writeUint(3); w.writeArrayHeader(1);
    w.writeMapHeader(2);
    w.writeText("id"); w.writeBytes(credId, credLen);
    w.writeText("type"); w.writeText("public-key");
  }
  if (hasOptions) {
    w.writeUint(5); w.writeMapHeader(1);
    w.writeText("up"); w.writeBool(optUp);
  }
  if (pinParam) {
    w.writeUint(6); w.writeBytes(pinParam->data(), pinParam->size());
    w.writeUint(7); w.writeUint(pinProto);
  }
  assert(w.ok());
  std::vector<uint8_t> out = {CTAP2_CMD_GET_ASSERTION};
  out.insert(out.end(), buf, buf + w.length());
  return out;
}

static std::vector<uint8_t> extractCredIdFromMakeResp(const uint8_t* resp, size_t respLen,
                                                      uint8_t expectedFlags = 0x41) {
  assert(respLen > 1 && resp[0] == CTAP2_OK);
  CborReader r(resp + 1, respLen - 1);
  size_t mLen = 0; assert(r.readMapHeader(mLen) && mLen == 3);
  std::vector<uint8_t> out;
  for (size_t i = 0; i < mLen; ++i) {
    uint64_t k = 0; assert(r.readUint(k));
    if (k == 2) {
      const uint8_t* ad = nullptr; size_t adLen = 0;
      assert(r.readBytes(ad, adLen));
      assert(ad[32] == expectedFlags);
      size_t idLen = (static_cast<size_t>(ad[53]) << 8) | ad[54];
      out.assign(ad + 55, ad + 55 + idLen);
    } else assert(r.skipValue());
  }
  assert(!out.empty());
  return out;
}

static void testCborCodec() {
  uint8_t buf[128];
  CborWriter w(buf, sizeof(buf));
  w.writeMapHeader(4);
  w.writeInt(0); w.writeUint(23);
  w.writeInt(-7); w.writeUint(2048);
  w.writeText("ok"); w.writeBool(true);
  const uint8_t raw[3] = {0xDE, 0xAD, 0xBE};
  w.writeBytes(raw, 3); w.writeNull();
  assert(w.ok());

  CborReader r(buf, w.length());
  size_t mLen = 0; assert(r.readMapHeader(mLen) && mLen == 4);
  int64_t iVal = 0; uint64_t uVal = 0; bool bVal = false;
  const char* tPtr = nullptr; size_t tLen = 0;
  const uint8_t* bPtr = nullptr; size_t bLen = 0;
  assert(r.readInt(iVal) && iVal == 0);
  assert(r.readUint(uVal) && uVal == 23);
  assert(r.readInt(iVal) && iVal == -7);
  assert(r.readUint(uVal) && uVal == 2048);
  assert(r.readText(tPtr, tLen) && CborReader::textEquals(tPtr, tLen, "ok"));
  assert(r.readBool(bVal) && bVal);
  assert(r.readBytes(bPtr, bLen) && bLen == 3 && memcmp(bPtr, raw, 3) == 0);
  assert(r.skipValue() && !r.hasMore());

  const uint8_t indef[2] = {0xBF, 0xFF};
  size_t tmp = 0;
  assert(!CborReader(indef, sizeof(indef)).readMapHeader(tmp));
  const uint8_t rsv[1] = {0x1C};
  uint64_t utmp = 0;
  assert(!CborReader(rsv, sizeof(rsv)).readUint(utmp));
  uint8_t deep[16]; memset(deep, 0x81, 12); deep[12] = 0x00;
  assert(!CborReader(deep, 13).skipValue());
  // Reject non-minimal integer/length encodings and invalid UTF-8
  const uint8_t nm1[2] = {0x18, 0x01};
  const uint8_t nm2[3] = {0x19, 0x00, 0x20};
  const uint8_t nm3[3] = {0x58, 0x01, 0xAA};
  const uint8_t nmSimple[2] = {0xF8, 0x10};
  assert(!CborReader(nm1, sizeof(nm1)).readUint(utmp));
  assert(!CborReader(nm2, sizeof(nm2)).readUint(utmp));
  assert(!CborReader(nm3, sizeof(nm3)).readBytes(bPtr, bLen));
  assert(!CborReader(nmSimple, sizeof(nmSimple)).skipValue());
  const uint8_t badUtf8Overlong[3] = {0x62, 0xC0, 0xAF};
  const uint8_t badUtf8Surr[4]     = {0x63, 0xED, 0xA0, 0x80};
  const uint8_t badUtf8Cont[2]     = {0x61, 0x80};
  assert(!CborReader(badUtf8Overlong, sizeof(badUtf8Overlong)).readText(tPtr, tLen));
  assert(!CborReader(badUtf8Surr, sizeof(badUtf8Surr)).readText(tPtr, tLen));
  assert(!CborReader(badUtf8Cont, sizeof(badUtf8Cont)).readText(tPtr, tLen));
  assert(!CborReader(badUtf8Overlong, sizeof(badUtf8Overlong)).skipValue());
  // Valid multi-byte UTF-8 and float16 0.0 remain accepted
  const uint8_t okUtf8[7] = {0x66, 0xE4, 0xB8, 0xAD, 0xE6, 0x96, 0x87};
  assert(CborReader(okUtf8, sizeof(okUtf8)).readText(tPtr, tLen) && tLen == 6);
  const uint8_t okF16[3] = {0xF9, 0x00, 0x00};
  assert(CborReader(okF16, sizeof(okF16)).skipValue());
  printf("[PASS] CBOR canonical encoder & strict decoder\n");
}

static void testCrypto() {
  MbedTlsFidoCrypto crypto(testRandom);
  const uint8_t key[32] = {1, 2, 3, 4};
  const uint8_t iv[12] = {5, 6, 7, 8};
  const uint8_t iv16[16] = {9, 8, 7, 6};
  const uint8_t aad[4] = {'r', 'p', 'i', 'd'};
  const uint8_t pt[16] = "SKeyFidoSecret!";
  uint8_t ct[16] = {0}, dec[16] = {0}, tag[16] = {0};

  assert(crypto.aes256GcmEncrypt(key, iv, aad, 4, pt, 16, ct, tag));
  assert(crypto.aes256GcmDecrypt(key, iv, aad, 4, ct, 16, tag, dec));
  assert(memcmp(pt, dec, 16) == 0);
  tag[0] ^= 0x01;
  assert(!crypto.aes256GcmDecrypt(key, iv, aad, 4, ct, 16, tag, dec));

  assert(crypto.aes256CbcEncryptNoPad(key, iv16, pt, 16, ct));
  assert(crypto.aes256CbcDecryptNoPad(key, iv16, ct, 16, dec));
  assert(memcmp(pt, dec, 16) == 0);

  uint8_t macOut[32];
  assert(crypto.hmacSha256(key, 32, pt, 16, macOut));

  uint8_t privA[32], xA[32], yA[32], privB[32], xB[32], yB[32];
  assert(crypto.p256GenerateKeyPair(privA, xA, yA));
  assert(crypto.p256GenerateKeyPair(privB, xB, yB));
  uint8_t hash[32] = {0}; crypto.sha256(pt, sizeof(pt), hash);
  uint8_t sig1[80], sig2[80]; size_t len1 = 0, len2 = 0;
  assert(crypto.p256EcdsaSignDer(privA, hash, sig1, sizeof(sig1), len1));
  assert(crypto.p256EcdsaSignDer(privA, hash, sig2, sizeof(sig2), len2));
  assert(len1 == len2 && memcmp(sig1, sig2, len1) == 0);
  uint8_t zAB[32], zBA[32];
  assert(crypto.p256EcdhSharedSecret(privA, xB, yB, zAB));
  assert(crypto.p256EcdhSharedSecret(privB, xA, yA, zBA));
  assert(memcmp(zAB, zBA, 32) == 0);
  printf("[PASS] mbedTLS FIDO crypto (AES-GCM, AES-CBC, HMAC, P-256, RFC 6979, ECDH)\n");
}

static void testCtap2M2AndM3(bool dumpVectors) {
  g_rngState = 0xC0FFEE42UL;
  MbedTlsFidoCrypto crypto(testRandom);
  MockStore store;
  MockPrompt prompt;
  Ctap2Engine engine(crypto, store, prompt);

  // CTAPHID advertises CAPFLAG_CBOR
  HidMockCtx hctx; hctx.engine = &engine;
  CtapHid hid(CtapHidCallbacks{hidSend, nullptr, nullptr, nullptr, hidCbor, &hctx});
  uint8_t initPkt[64] = {0xFF, 0xFF, 0xFF, 0xFF, CMD_INIT | 0x80, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8};
  hid.onPacket(initPkt, 10);
  assert((hctx.tx[0][7 + 16] & (CAPFLAG_CBOR | CAPFLAG_NMSG)) == (CAPFLAG_CBOR | CAPFLAG_NMSG));

  uint8_t resp[2048];
  size_t respLen = 0;

  // 1. GetInfo (before PIN)
  uint8_t getInfoReq[1] = {CTAP2_CMD_GET_INFO};
  assert(engine.handleCbor(1, getInfoReq, 1, resp, sizeof(resp), respLen, 100));
  assert(resp[0] == CTAP2_OK);
  if (dumpVectors) printHex("GET_INFO_RESP", resp, respLen);

  // 2. Stateless MakeCredential & GetAssertion (before PIN set)
  const char* rpId = "webauthn.io";
  const uint8_t regCdh[32] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                              0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
                              0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
                              0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F};
  const uint8_t gaCdh[32]  = {0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
                              0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
                              0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                              0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
  const uint8_t userId1[8] = {0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4};
  const uint8_t userId2[8] = {0xAA, 0xBB, 0xCC, 0xDD, 5, 6, 7, 8};

  auto badAlg = buildMakeCredReq(rpId, regCdh, userId1, 8, "alice", false, nullptr, 0, nullptr, 2, 0, -257);
  assert(engine.handleCbor(1, badAlg.data(), badAlg.size(), resp, sizeof(resp), respLen, 200));
  assert(resp[0] == CTAP2_ERR_UNSUPPORTED_ALGORITHM);

  auto mcReq = buildMakeCredReq(rpId, regCdh, userId1, 8, "alice@example.com");
  assert(engine.handleCbor(1, mcReq.data(), mcReq.size(), resp, sizeof(resp), respLen, 200));
  assert(resp[0] == CTAP2_OK);
  auto credId = extractCredIdFromMakeResp(resp, respLen, 0x41);
  if (dumpVectors) {
    printHex("MAKE_CRED_RP", reinterpret_cast<const uint8_t*>(rpId), strlen(rpId));
    printHex("MAKE_CRED_CDH", regCdh, sizeof(regCdh));
    printHex("MAKE_CRED_RESP", resp, respLen);
  }

  auto gaReq = buildGetAssertionReq(rpId, gaCdh, credId.data(), credId.size());
  assert(engine.handleCbor(1, gaReq.data(), gaReq.size(), resp, sizeof(resp), respLen, 300));
  assert(resp[0] == CTAP2_OK && store.counter == 1);
  if (dumpVectors) {
    printHex("GET_ASSERT_CDH", gaCdh, sizeof(gaCdh));
    printHex("GET_ASSERT_RESP", resp, respLen);
  }

  // Cross-RP replay rejected
  auto gaEvil = buildGetAssertionReq("evil.example", gaCdh, credId.data(), credId.size());
  assert(engine.handleCbor(1, gaEvil.data(), gaEvil.size(), resp, sizeof(resp), respLen, 310));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // 3. M3 ClientPIN Protocol 2: policy, setPIN, changePIN, wrong retries & power-cycle block
  HostPinSession host2;
  host2.negotiate(crypto, engine, 2);
  assert(host2.setPin(crypto, engine, "123") == CTAP2_ERR_PIN_POLICY_VIOLATION);
  assert(host2.setPin(crypto, engine, "123456") == CTAP2_OK);
  assert(store.hasPin() && store.retries == 8);

  // Change PIN with wrong old PIN -> decrements retries and rotates device ECDH key
  assert(host2.changePin(crypto, engine, "000000", "654321") == CTAP2_ERR_PIN_INVALID);
  assert(store.retries == 7);
  // Replaying with stale ECDH key fails MAC check without decrementing retries
  assert(host2.changePin(crypto, engine, "000000", "654321") == CTAP2_ERR_PIN_AUTH_INVALID);
  assert(store.retries == 7);
  // 2nd wrong (re-negotiated) -> 6 retries, 3rd wrong (re-negotiated) -> PIN_AUTH_BLOCKED
  host2.negotiate(crypto, engine, 2);
  assert(host2.changePin(crypto, engine, "000000", "654321") == CTAP2_ERR_PIN_INVALID);
  assert(store.retries == 6);
  host2.negotiate(crypto, engine, 2);
  assert(host2.changePin(crypto, engine, "000000", "654321") == CTAP2_ERR_PIN_AUTH_BLOCKED);
  assert(store.retries == 5);

  // Power cycle resets temporary 3-strike block
  engine.onPowerCycle();
  host2.negotiate(crypto, engine, 2);
  assert(host2.changePin(crypto, engine, "123456", "654321") == CTAP2_OK);
  assert(store.retries == 8);

  // Protocol 1 compatibility check
  HostPinSession host1;
  host1.negotiate(crypto, engine, 1);
  assert(host1.getToken(crypto, engine, "654321") == CTAP2_OK);

  // Protocol 2 token with permissions & rpId scoping
  assert(host2.getToken(crypto, engine, "654321", PERM_MC | PERM_GA, rpId, 1000) == CTAP2_OK);
  auto mcPinParam = host2.mac(crypto, host2.token, regCdh, 32);

  // Missing PIN now rejected
  auto mcNoPin = buildMakeCredReq(rpId, regCdh, userId1, 8, "alice", true);
  assert(engine.handleCbor(1, mcNoPin.data(), mcNoPin.size(), resp, sizeof(resp), respLen, 1100));
  assert(resp[0] == CTAP2_ERR_PIN_REQUIRED);

  // 4. Discoverable Resident Keys (rk=true) + duplicate overwrite + credProtect=2
  auto rk1Req = buildMakeCredReq(rpId, regCdh, userId1, 8, "alice@webauthn.io", true,
                                 nullptr, 0, &mcPinParam, 2, 2);
  assert(engine.handleCbor(1, rk1Req.data(), rk1Req.size(), resp, sizeof(resp), respLen, 1200));
  assert(resp[0] == CTAP2_OK && store.rks.size() == 1);
  extractCredIdFromMakeResp(resp, respLen, 0xC5); // UP|UV|AT|ED (credProtect)

  // Duplicate (rpIdHash, userId1) overwrites existing RK (still count == 1, replaces keypair)
  assert(host2.getToken(crypto, engine, "654321", PERM_MC | PERM_GA, rpId, 1205) == CTAP2_OK);
  mcPinParam = host2.mac(crypto, host2.token, regCdh, 32);
  rk1Req = buildMakeCredReq(rpId, regCdh, userId1, 8, "alice@webauthn.io", true,
                            nullptr, 0, &mcPinParam, 2, 2);
  assert(engine.handleCbor(1, rk1Req.data(), rk1Req.size(), resp, sizeof(resp), respLen, 1210));
  assert(resp[0] == CTAP2_OK && store.rks.size() == 1);
  if (dumpVectors) printHex("RK_MAKE_CRED_RESP", resp, respLen);

  // Add 2nd user for same RP
  assert(host2.getToken(crypto, engine, "654321", PERM_MC | PERM_GA, rpId, 1215) == CTAP2_OK);
  mcPinParam = host2.mac(crypto, host2.token, regCdh, 32);
  auto rk2Req = buildMakeCredReq(rpId, regCdh, userId2, 8, "bob@webauthn.io", true,
                                 nullptr, 0, &mcPinParam, 2, 2);
  assert(engine.handleCbor(1, rk2Req.data(), rk2Req.size(), resp, sizeof(resp), respLen, 1220));
  assert(resp[0] == CTAP2_OK && store.rks.size() == 2);

  // Empty allowList WITHOUT PIN fails credProtect=2 filter
  auto gaRkNoPin = buildGetAssertionReq(rpId, gaCdh, nullptr, 0);
  assert(engine.handleCbor(1, gaRkNoPin.data(), gaRkNoPin.size(), resp, sizeof(resp), respLen, 1230));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // Wrong RP token rejected (fresh token scoped to rpId)
  assert(host2.getToken(crypto, engine, "654321", PERM_GA, rpId, 1235) == CTAP2_OK);
  auto gaPinParam = host2.mac(crypto, host2.token, gaCdh, 32);
  auto gaWrongRpTok = buildGetAssertionReq("other.example", gaCdh, nullptr, 0, false, true, &gaPinParam, 2);
  assert(engine.handleCbor(1, gaWrongRpTok.data(), gaWrongRpTok.size(), resp, sizeof(resp), respLen, 1240));
  assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);

  // Empty allowList WITH PIN returns 2 assertions (GetAssertion + GetNextAssertion)
  auto gaRkReq = buildGetAssertionReq(rpId, gaCdh, nullptr, 0, false, true, &gaPinParam, 2);
  assert(engine.handleCbor(1, gaRkReq.data(), gaRkReq.size(), resp, sizeof(resp), respLen, 1250));
  assert(resp[0] == CTAP2_OK && store.counter == 2);
  if (dumpVectors) printHex("RK_GET_ASSERT_RESP", resp, respLen);

  uint8_t nextReq[1] = {CTAP2_CMD_GET_NEXT_ASSERTION};
  assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, 1260));
  assert(resp[0] == CTAP2_OK);
  // Exhausted queue returns NOT_ALLOWED
  assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, 1270));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

  // 5. Exportable Seed policy forces signCount = 0 (fresh token after prior UP consumed PERM_GA)
  store.policy = BackupPolicy::EXPORTABLE_SEED;
  assert(host2.getToken(crypto, engine, "654321", PERM_GA, rpId, 1275) == CTAP2_OK);
  gaPinParam = host2.mac(crypto, host2.token, gaCdh, 32);
  auto gaExpReq = buildGetAssertionReq(rpId, gaCdh, nullptr, 0, false, true, &gaPinParam, 2);
  assert(engine.handleCbor(1, gaExpReq.data(), gaExpReq.size(), resp, sizeof(resp), respLen, 1280));
  assert(resp[0] == CTAP2_OK && store.counter == 2); // counter NOT incremented

  // 6. authenticatorReset (10s window, sticky across millis() wraparound until power cycle)
  uint8_t resetReq[1] = {CTAP2_CMD_RESET};
  assert(engine.handleCbor(1, resetReq, 1, resp, sizeof(resp), respLen, 15000));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED); // after 10s boot window
  assert(engine.handleCbor(1, resetReq, 1, resp, sizeof(resp), respLen, 5000));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED); // wraparound must NOT reopen reset window
  engine.onPowerCycle();
  assert(engine.handleCbor(1, resetReq, 1, resp, sizeof(resp), respLen, 5000));
  assert(resp[0] == CTAP2_OK && !store.hasPin() && store.rks.empty());

  if (!dumpVectors) {
    printf("[PASS] CTAP2.1 M3 (ClientPIN v1/v2, RK overwrite, credProtect, GetNextAssertion, Export policy, Reset)\n");
  }
}

static std::vector<uint8_t> buildGetAssertionHmacReq(const char* rpId,
                                                    const uint8_t cdh[32],
                                                    const uint8_t* credId, size_t credLen,
                                                    HostPinSession& hs,
                                                    MbedTlsFidoCrypto& crypto,
                                                    const uint8_t* salts, size_t saltLen,
                                                    bool corruptAuth = false,
                                                    const std::vector<uint8_t>* pinParam = nullptr,
                                                    uint8_t pinProto = 2) {
  auto saltEnc = hs.enc(crypto, salts, saltLen);
  auto saltAuth = hs.mac(crypto, hs.hmacKey, saltEnc.data(), saltEnc.size());
  if (corruptAuth) saltAuth[0] ^= 0xFF;

  uint8_t buf[768];
  CborWriter w(buf, sizeof(buf));
  size_t fields = pinParam ? 6 : 4;
  w.writeMapHeader(fields);
  w.writeUint(1); w.writeText(rpId);
  w.writeUint(2); w.writeBytes(cdh, 32);
  w.writeUint(3); w.writeArrayHeader(1);
    w.writeMapHeader(2);
    w.writeText("id"); w.writeBytes(credId, credLen);
    w.writeText("type"); w.writeText("public-key");
  w.writeUint(4); w.writeMapHeader(1);
    w.writeText("hmac-secret"); w.writeMapHeader(4);
    w.writeUint(1); hs.writeHostCoseKey(w);
    w.writeUint(2); w.writeBytes(saltEnc.data(), saltEnc.size());
    w.writeUint(3); w.writeBytes(saltAuth.data(), saltAuth.size());
    w.writeUint(4); w.writeUint(hs.proto);
  if (pinParam) {
    w.writeUint(6); w.writeBytes(pinParam->data(), pinParam->size());
    w.writeUint(7); w.writeUint(pinProto);
  }
  assert(w.ok());
  std::vector<uint8_t> out = {CTAP2_CMD_GET_ASSERTION};
  out.insert(out.end(), buf, buf + w.length());
  return out;
}

static std::vector<uint8_t> extractHmacSecretFromGaResp(const uint8_t* resp, size_t respLen,
                                                        uint8_t expectedFlags = 0x85) {
  assert(respLen > 1 && resp[0] == CTAP2_OK);
  CborReader r(resp + 1, respLen - 1);
  size_t m = 0; assert(r.readMapHeader(m));
  for (size_t i = 0; i < m; ++i) {
    uint64_t k = 0; assert(r.readUint(k));
    if (k == 2) {
      const uint8_t* ad = nullptr; size_t adLen = 0;
      assert(r.readBytes(ad, adLen) && adLen > 37);
      assert(ad[32] == expectedFlags);
      CborReader er(ad + 37, adLen - 37);
      size_t em = 0; assert(er.readMapHeader(em) && em == 1);
      const char* ek = nullptr; size_t ekl = 0;
      assert(er.readText(ek, ekl) && CborReader::textEquals(ek, ekl, "hmac-secret"));
      const uint8_t* out = nullptr; size_t outLen = 0;
      assert(er.readBytes(out, outLen));
      return std::vector<uint8_t>(out, out + outLen);
    } else {
      assert(r.skipValue());
    }
  }
  assert(false && "Missing hmac-secret in authData");
  return {};
}

static std::vector<uint8_t> buildCredMgmtReq(uint8_t subCmd,
                                             const std::vector<uint8_t>& rawParams,
                                             HostPinSession& pin,
                                             MbedTlsFidoCrypto& crypto,
                                             bool withAuth = true) {
  uint8_t buf[512];
  CborWriter w(buf, sizeof(buf));
  size_t fields = withAuth ? (rawParams.empty() ? 3 : 4) : 1;
  w.writeMapHeader(fields);
  w.writeUint(1); w.writeUint(subCmd);
  if (!rawParams.empty()) {
    w.writeUint(2); w.writeRaw(rawParams.data(), rawParams.size());
  }
  if (withAuth) {
    std::vector<uint8_t> macIn = {subCmd};
    macIn.insert(macIn.end(), rawParams.begin(), rawParams.end());
    auto auth = pin.mac(crypto, pin.token, macIn.data(), macIn.size());
    w.writeUint(3); w.writeUint(pin.proto);
    w.writeUint(4); w.writeBytes(auth.data(), auth.size());
  }
  assert(w.ok());
  std::vector<uint8_t> out = {CTAP2_CMD_CRED_MGMT};
  out.insert(out.end(), buf, buf + w.length());
  return out;
}

static void testCtap2M4(bool dumpVectors) {
  g_rngState = 0x51C0FFEEUL;
  MbedTlsFidoCrypto crypto(testRandom);
  MockStore store;
  MockPrompt prompt;
  Ctap2Engine engine(crypto, store, prompt);

  uint8_t resp[2048];
  size_t respLen = 0;

  HostPinSession pin;
  pin.negotiate(crypto, engine, 2);
  assert(pin.setPin(crypto, engine, "246810") == CTAP2_OK);
  assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 1000) == CTAP2_OK);

  const uint8_t regCdh[32] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                              0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
                              0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
                              0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F};
  const uint8_t gaCdh[32]  = {0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
                              0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
                              0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                              0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
  const uint8_t u1[4] = {1, 2, 3, 4}, u2[4] = {5, 6, 7, 8}, u3[4] = {9, 10, 11, 12};

  // 1. Register 3 RKs across 2 RPs; rk1 has credProtect=2 & hmac-secret=true
  auto mcPin = pin.mac(crypto, pin.token, regCdh, 32);
  auto r1 = buildMakeCredReq("webauthn.io", regCdh, u1, 4, "alice@webauthn.io", true,
                             nullptr, 0, &mcPin, 2, 2, -7, false, true);
  assert(engine.handleCbor(1, r1.data(), r1.size(), resp, sizeof(resp), respLen, 1100));
  auto cred1 = extractCredIdFromMakeResp(resp, respLen, 0xC5);
  if (dumpVectors) printHex("HS_MAKE_CRED_RESP", resp, respLen);

  assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 1105) == CTAP2_OK);
  mcPin = pin.mac(crypto, pin.token, regCdh, 32);
  auto r2 = buildMakeCredReq("webauthn.io", regCdh, u2, 4, "bob@webauthn.io", true,
                             nullptr, 0, &mcPin, 2, 1, -7, false, false);
  assert(engine.handleCbor(1, r2.data(), r2.size(), resp, sizeof(resp), respLen, 1110));
  auto cred2 = extractCredIdFromMakeResp(resp, respLen, 0xC5);

  assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 1115) == CTAP2_OK);
  mcPin = pin.mac(crypto, pin.token, regCdh, 32);
  auto r3 = buildMakeCredReq("github.com", regCdh, u3, 4, "dev@github.com", true,
                             nullptr, 0, &mcPin, 2, 1, -7, false, false);
  assert(engine.handleCbor(1, r3.data(), r3.size(), resp, sizeof(resp), respLen, 1120));
  (void)extractCredIdFromMakeResp(resp, respLen, 0xC5);
  assert(store.rks.size() == 3);

  // 2. hmac-secret Protocol 2 (64B two-salt), deterministic & UV separation, bad saltAuth
  uint8_t salts[64];
  for (size_t i = 0; i < sizeof(salts); ++i) salts[i] = static_cast<uint8_t>(i + 1);
  HostPinSession hs2; hs2.negotiate(crypto, engine, 2);
  assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 1195) == CTAP2_OK);
  auto gaPin = pin.mac(crypto, pin.token, gaCdh, 32);

  auto badHs = buildGetAssertionHmacReq("webauthn.io", gaCdh, cred1.data(), cred1.size(),
                                        hs2, crypto, salts, 64, true, &gaPin, 2);
  assert(engine.handleCbor(1, badHs.data(), badHs.size(), resp, sizeof(resp), respLen, 1200));
  assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);

  auto gaHs1 = buildGetAssertionHmacReq("webauthn.io", gaCdh, cred1.data(), cred1.size(),
                                        hs2, crypto, salts, 64, false, &gaPin, 2);
  assert(engine.handleCbor(1, gaHs1.data(), gaHs1.size(), resp, sizeof(resp), respLen, 1210));
  auto enc1 = extractHmacSecretFromGaResp(resp, respLen, 0x85);
  auto dec1 = hs2.dec(crypto, enc1.data(), enc1.size());
  assert(dec1.size() == 64);
  if (dumpVectors) printHex("HS_GET_ASSERT_RESP", resp, respLen);

  // Repeat with Protocol 1 and 32B single-salt -> first 32B matches dec1[0..31] when UV=true
  HostPinSession hs1; hs1.negotiate(crypto, engine, 1);
  assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 1215) == CTAP2_OK);
  gaPin = pin.mac(crypto, pin.token, gaCdh, 32);
  auto gaHsP1 = buildGetAssertionHmacReq("webauthn.io", gaCdh, cred1.data(), cred1.size(),
                                         hs1, crypto, salts, 32, false, &gaPin, 2);
  assert(engine.handleCbor(1, gaHsP1.data(), gaHsP1.size(), resp, sizeof(resp), respLen, 1220));
  auto encP1 = extractHmacSecretFromGaResp(resp, respLen, 0x85);
  auto decP1 = hs1.dec(crypto, encP1.data(), encP1.size());
  assert(decP1.size() == 32 && memcmp(decP1.data(), dec1.data(), 32) == 0);

  // Same salt with UV=false -> must produce a different secret
  auto gaHsNoUv = buildGetAssertionHmacReq("webauthn.io", gaCdh, cred1.data(), cred1.size(),
                                           hs2, crypto, salts, 32, false, nullptr, 2);
  assert(engine.handleCbor(1, gaHsNoUv.data(), gaHsNoUv.size(), resp, sizeof(resp), respLen, 1230));
  auto encNoUv = extractHmacSecretFromGaResp(resp, respLen, 0x81);
  auto decNoUv = hs2.dec(crypto, encNoUv.data(), encNoUv.size());
  assert(decNoUv.size() == 32 && memcmp(decNoUv.data(), dec1.data(), 32) != 0);

  // 3. CredentialManagement (0x0A) — token WITHOUT PERM_CM rejected
  assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 1295) == CTAP2_OK);
  auto cmDenied = buildCredMgmtReq(CM_CMD_GET_CREDS_METADATA, {}, pin, crypto);
  assert(engine.handleCbor(1, cmDenied.data(), cmDenied.size(), resp, sizeof(resp), respLen, 1300));
  assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);

  // Acquire PERM_CM token
  assert(pin.getToken(crypto, engine, "246810", PERM_CM, nullptr, 1310) == CTAP2_OK);

  // getCredsMetadata -> existing=3, remaining=5
  auto cmMeta = buildCredMgmtReq(CM_CMD_GET_CREDS_METADATA, {}, pin, crypto);
  assert(engine.handleCbor(1, cmMeta.data(), cmMeta.size(), resp, sizeof(resp), respLen, 1320));
  assert(resp[0] == CTAP2_OK);
  {
    CborReader r(resp + 1, respLen - 1);
    size_t m = 0; assert(r.readMapHeader(m) && m == 2);
    uint64_t k, v;
    assert(r.readUint(k) && k == 1 && r.readUint(v) && v == 3);
    assert(r.readUint(k) && k == 2 && r.readUint(v) && v == 5);
  }

  // enumerateRPsBegin + Next -> 2 unique RPs
  auto cmRpBeg = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_BEGIN, {}, pin, crypto);
  assert(engine.handleCbor(1, cmRpBeg.data(), cmRpBeg.size(), resp, sizeof(resp), respLen, 1330));
  assert(resp[0] == CTAP2_OK);
  auto cmRpNext = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_NEXT, {}, pin, crypto, false);
  assert(engine.handleCbor(1, cmRpNext.data(), cmRpNext.size(), resp, sizeof(resp), respLen, 1340));
  assert(resp[0] == CTAP2_OK);
  assert(engine.handleCbor(1, cmRpNext.data(), cmRpNext.size(), resp, sizeof(resp), respLen, 1350));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

  // enumerateCredentialsBegin + Next for webauthn.io -> 2 creds
  uint8_t rpHash[32] = {0};
  assert(crypto.sha256(reinterpret_cast<const uint8_t*>("webauthn.io"), 11, rpHash));
  uint8_t pBuf[64];
  CborWriter pw(pBuf, sizeof(pBuf));
  pw.writeMapHeader(1); pw.writeUint(1); pw.writeBytes(rpHash, 32);
  auto cmCredBeg = buildCredMgmtReq(CM_CMD_ENUMERATE_CREDS_BEGIN,
                                    std::vector<uint8_t>(pBuf, pBuf + pw.length()), pin, crypto);
  assert(engine.handleCbor(1, cmCredBeg.data(), cmCredBeg.size(), resp, sizeof(resp), respLen, 1360));
  assert(resp[0] == CTAP2_OK);
  auto cmCredNext = buildCredMgmtReq(CM_CMD_ENUMERATE_CREDS_NEXT, {}, pin, crypto, false);
  assert(engine.handleCbor(1, cmCredNext.data(), cmCredNext.size(), resp, sizeof(resp), respLen, 1370));
  assert(resp[0] == CTAP2_OK);
  assert(engine.handleCbor(1, cmCredNext.data(), cmCredNext.size(), resp, sizeof(resp), respLen, 1380));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

  // updateUserInformation on cred2
  uint8_t uBuf[160];
  CborWriter uw(uBuf, sizeof(uBuf));
  uw.writeMapHeader(2);
  uw.writeUint(2); uw.writeMapHeader(2);
    uw.writeText("id"); uw.writeBytes(cred2.data(), cred2.size());
    uw.writeText("type"); uw.writeText("public-key");
  uw.writeUint(3); uw.writeMapHeader(3);
    uw.writeText("id"); uw.writeBytes(u2, sizeof(u2));
    uw.writeText("name"); uw.writeText("bob2@webauthn.io");
    uw.writeText("displayName"); uw.writeText("Bob Updated");
  auto cmUpd = buildCredMgmtReq(CM_CMD_UPDATE_USER_INFO,
                                std::vector<uint8_t>(uBuf, uBuf + uw.length()), pin, crypto);
  assert(engine.handleCbor(1, cmUpd.data(), cmUpd.size(), resp, sizeof(resp), respLen, 1390));
  assert(resp[0] == CTAP2_OK && strcmp(store.rks[1].userDisplayName, "Bob Updated") == 0);

  // deleteCredential on cred2 -> count becomes 2, second delete -> NO_CREDENTIALS
  uint8_t dBuf[64];
  CborWriter dw(dBuf, sizeof(dBuf));
  dw.writeMapHeader(1);
  dw.writeUint(2); dw.writeMapHeader(2);
    dw.writeText("id"); dw.writeBytes(cred2.data(), cred2.size());
    dw.writeText("type"); dw.writeText("public-key");
  std::vector<uint8_t> delParams(dBuf, dBuf + dw.length());
  auto cmDel = buildCredMgmtReq(CM_CMD_DELETE_CREDENTIAL, delParams, pin, crypto);
  assert(engine.handleCbor(1, cmDel.data(), cmDel.size(), resp, sizeof(resp), respLen, 1400));
  assert(resp[0] == CTAP2_OK && store.rks.size() == 2);
  assert(engine.handleCbor(1, cmDel.data(), cmDel.size(), resp, sizeof(resp), respLen, 1410));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  if (!dumpVectors) {
    printf("[PASS] CTAP2.1 M4 (hmac-secret v1/v2 32B/64B & UV separation, CredentialManagement 0x0A)\n");
  }
}

static void testCryptoSelfTest() {
  MbedTlsFidoCrypto crypto(testRandom);
  assert(runCryptoSelfTest(crypto) == CryptoPostError::OK);

  struct FaultCrypto : IFidoCrypto {
    IFidoCrypto& base;
    int fault = 0; // 1=RNG, 2=SHA256, 3=GCM tamper, 4=ECDSA tamper
    FaultCrypto(IFidoCrypto& b, int f) : base(b), fault(f) {}
    bool randomBytes(uint8_t* out, size_t len) override {
      if (fault == 1) { memset(out, 0, len); return true; }
      return base.randomBytes(out, len);
    }
    bool sha256(const uint8_t* d, size_t l, uint8_t o[32]) override {
      bool ok = base.sha256(d, l, o);
      if (ok && fault == 2) o[0] ^= 0x01;
      return ok;
    }
    bool hkdfSha256(const uint8_t* i, size_t il, const uint8_t* info, size_t infol, uint8_t* o, size_t ol) override {
      return base.hkdfSha256(i, il, info, infol, o, ol);
    }
    bool hmacSha256(const uint8_t* k, size_t kl, const uint8_t* d, size_t dl, uint8_t o[32]) override {
      return base.hmacSha256(k, kl, d, dl, o);
    }
    bool aes256CbcEncryptNoPad(const uint8_t k[32], const uint8_t iv[16], const uint8_t* p, size_t l, uint8_t* c) override {
      return base.aes256CbcEncryptNoPad(k, iv, p, l, c);
    }
    bool aes256CbcDecryptNoPad(const uint8_t k[32], const uint8_t iv[16], const uint8_t* c, size_t l, uint8_t* p) override {
      return base.aes256CbcDecryptNoPad(k, iv, c, l, p);
    }
    bool aes256GcmEncrypt(const uint8_t k[32], const uint8_t iv[12], const uint8_t* a, size_t al,
                          const uint8_t* p, size_t pl, uint8_t* c, uint8_t t[16]) override {
      return base.aes256GcmEncrypt(k, iv, a, al, p, pl, c, t);
    }
    bool aes256GcmDecrypt(const uint8_t k[32], const uint8_t iv[12], const uint8_t* a, size_t al,
                          const uint8_t* c, size_t cl, const uint8_t t[16], uint8_t* p) override {
      if (fault == 3) { (void)base.aes256GcmDecrypt(k, iv, a, al, c, cl, t, p); return true; }
      return base.aes256GcmDecrypt(k, iv, a, al, c, cl, t, p);
    }
    bool p256GenerateKeyPair(uint8_t priv[32], uint8_t x[32], uint8_t y[32]) override {
      return base.p256GenerateKeyPair(priv, x, y);
    }
    bool p256PublicFromPrivate(const uint8_t priv[32], uint8_t x[32], uint8_t y[32]) override {
      return base.p256PublicFromPrivate(priv, x, y);
    }
    bool p256EcdsaSignDer(const uint8_t priv[32], const uint8_t h[32], uint8_t* s, size_t ms, size_t& os) override {
      return base.p256EcdsaSignDer(priv, h, s, ms, os);
    }
    bool p256EcdsaVerifyDer(const uint8_t x[32], const uint8_t y[32], const uint8_t h[32],
                            const uint8_t* s, size_t sl) override {
      if (fault == 4) return true;
      return base.p256EcdsaVerifyDer(x, y, h, s, sl);
    }
    bool p256EcdhSharedSecret(const uint8_t priv[32], const uint8_t px[32], const uint8_t py[32], uint8_t sx[32]) override {
      return base.p256EcdhSharedSecret(priv, px, py, sx);
    }
  };

  FaultCrypto fRng(crypto, 1), fSha(crypto, 2), fGcm(crypto, 3), fEcdsa(crypto, 4);
  assert(runCryptoSelfTest(fRng) == CryptoPostError::RNG);
  assert(runCryptoSelfTest(fSha) == CryptoPostError::SHA256);
  assert(runCryptoSelfTest(fGcm) == CryptoPostError::AES_GCM);
  assert(runCryptoSelfTest(fEcdsa) == CryptoPostError::P256_ECDSA);
  printf("[PASS] Crypto POST KAT & fault-injection checks (RNG/SHA256/HMAC/GCM/P256/ECDH/ECDSA)\n");
}

static void testSecurityHardening() {
  g_rngState = 0x9E3779B9UL;
  MbedTlsFidoCrypto crypto(testRandom);
  MockStore store;
  MockPrompt prompt;
  Ctap2Engine engine(crypto, store, prompt);

  uint8_t resp[2048];
  size_t respLen = 0;

  auto getDevPubX = [&]() -> std::vector<uint8_t> {
    uint8_t reqBuf[32];
    CborWriter w(reqBuf, sizeof(reqBuf));
    w.writeMapHeader(2);
    w.writeUint(1); w.writeUint(2);
    w.writeUint(2); w.writeUint(PIN_CMD_GET_KEY_AGREEMENT);
    std::vector<uint8_t> req = {CTAP2_CMD_CLIENT_PIN};
    req.insert(req.end(), reqBuf, reqBuf + w.length());
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, 500));
    assert(resp[0] == CTAP2_OK);
    CborReader r(resp + 1, respLen - 1);
    size_t m = 0; assert(r.readMapHeader(m) && m == 1);
    uint64_t k = 0; assert(r.readUint(k) && k == 1);
    size_t cm = 0; assert(r.readMapHeader(cm) && cm == 5);
    std::vector<uint8_t> x;
    for (size_t i = 0; i < cm; ++i) {
      int64_t ck = 0; assert(r.readInt(ck));
      if (ck == -2) {
        const uint8_t* ptr = nullptr; size_t l = 0;
        assert(r.readBytes(ptr, l) && l == 32);
        x.assign(ptr, ptr + 32);
      } else {
        assert(r.skipValue());
      }
    }
    return x;
  };

  HostPinSession pin;
  pin.negotiate(crypto, engine, 2);
  auto pubXBefore = getDevPubX();
  assert(pin.setPin(crypto, engine, "246810") == CTAP2_OK);
  // Wrong PIN on getPinToken must rotate device ephemeral ECDH key
  assert(pin.getToken(crypto, engine, "999999", PERM_MC | PERM_GA, nullptr, 600) == CTAP2_ERR_PIN_INVALID);
  auto pubXAfterWrong = getDevPubX();
  assert(pubXBefore != pubXAfterWrong);

  // Re-negotiate and get valid token
  pin.negotiate(crypto, engine, 2);
  assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA | PERM_CM, nullptr, 700) == CTAP2_OK);

  const uint8_t regCdh[32] = {0x31, 0x32, 0x33, 0x34};
  const uint8_t gaCdh[32]  = {0x41, 0x42, 0x43, 0x44};
  const uint8_t u1[4] = {1, 2, 3, 4}, uWrong[4] = {9, 9, 9, 9};
  auto mcPin = pin.mac(crypto, pin.token, regCdh, 32);
  auto r1 = buildMakeCredReq("example.com", regCdh, u1, 4, "alice@example.com", true,
                             nullptr, 0, &mcPin, 2, 1, -7, false, true);
  assert(engine.handleCbor(1, r1.data(), r1.size(), resp, sizeof(resp), respLen, 800));
  auto rkCred = extractCredIdFromMakeResp(resp, respLen, 0xC5);

  // 1. up=false rejects hmac-secret
  uint8_t salt[32] = {0x55};
  HostPinSession hs; hs.negotiate(crypto, engine, 2);
  {
    auto saltEnc = hs.enc(crypto, salt, 32);
    auto saltAuth = hs.mac(crypto, hs.hmacKey, saltEnc.data(), saltEnc.size());
    uint8_t buf[512];
    CborWriter w(buf, sizeof(buf));
    w.writeMapHeader(5);
    w.writeUint(1); w.writeText("example.com");
    w.writeUint(2); w.writeBytes(gaCdh, 32);
    w.writeUint(3); w.writeArrayHeader(1);
      w.writeMapHeader(2);
      w.writeText("id"); w.writeBytes(rkCred.data(), rkCred.size());
      w.writeText("type"); w.writeText("public-key");
    w.writeUint(4); w.writeMapHeader(1);
      w.writeText("hmac-secret"); w.writeMapHeader(4);
      w.writeUint(1); hs.writeHostCoseKey(w);
      w.writeUint(2); w.writeBytes(saltEnc.data(), saltEnc.size());
      w.writeUint(3); w.writeBytes(saltAuth.data(), saltAuth.size());
      w.writeUint(4); w.writeUint(2);
    w.writeUint(5); w.writeMapHeader(1);
      w.writeText("up"); w.writeBool(false);
    std::vector<uint8_t> req = {CTAP2_CMD_GET_ASSERTION};
    req.insert(req.end(), buf, buf + w.length());
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, 900));
    assert(resp[0] == CTAP2_ERR_INVALID_OPTION);
  }

  // 2. up=false with valid pinParam succeeds (UP=0, UV=1, signCount=0, includes user) for allowList & discoverable
  // Re-acquire token because r1 (UP=true) consumed PERM_MC | PERM_GA.
  assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA | PERM_CM, nullptr, 905) == CTAP2_OK);
  auto gaPin = pin.mac(crypto, pin.token, gaCdh, 32);
  auto checkPinSilentOk = [&](const std::vector<uint8_t>& req) {
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, 910));
    assert(resp[0] == CTAP2_OK);
    CborReader r(resp + 1, respLen - 1);
    size_t m = 0; assert(r.readMapHeader(m) && m == 4);
    bool sawUser = false, sawAuth = false;
    for (size_t i = 0; i < m; ++i) {
      uint64_t k = 0; assert(r.readUint(k));
      if (k == 2) {
        const uint8_t* ad = nullptr; size_t adLen = 0;
        assert(r.readBytes(ad, adLen) && adLen == 37);
        assert(ad[32] == 0x04); // UP=0, UV=1
        assert(ad[33] == 0 && ad[34] == 0 && ad[35] == 0 && ad[36] == 0);
        sawAuth = true;
      } else if (k == 4) {
        sawUser = true;
        assert(r.skipValue());
      } else {
        assert(r.skipValue());
      }
    }
    assert(sawUser && sawAuth);
  };
  checkPinSilentOk(buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(), true, false, &gaPin, 2));
  checkPinSilentOk(buildGetAssertionReq("example.com", gaCdh, nullptr, 0, true, false, &gaPin, 2));

  // 2b. explicit allowList with only a 16-byte foreign ID returns NO_CREDENTIALS (no fallback to RK)
  uint8_t foreignId[16] = {0xDE, 0xAD};
  auto gaForeign = buildGetAssertionReq("example.com", gaCdh, foreignId, sizeof(foreignId), true, false, &gaPin, 2);
  assert(engine.handleCbor(1, gaForeign.data(), gaForeign.size(), resp, sizeof(resp), respLen, 915));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // 3. up=false rejects uv=true
  {
    uint8_t buf[256];
    CborWriter w(buf, sizeof(buf));
    w.writeMapHeader(4);
    w.writeUint(1); w.writeText("example.com");
    w.writeUint(2); w.writeBytes(gaCdh, 32);
    w.writeUint(3); w.writeArrayHeader(1);
      w.writeMapHeader(2);
      w.writeText("id"); w.writeBytes(rkCred.data(), rkCred.size());
      w.writeText("type"); w.writeText("public-key");
    w.writeUint(5); w.writeMapHeader(2);
      w.writeText("up"); w.writeBool(false);
      w.writeText("uv"); w.writeBool(true);
    std::vector<uint8_t> req = {CTAP2_CMD_GET_ASSERTION};
    req.insert(req.end(), buf, buf + w.length());
    assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, 920));
    assert(resp[0] == CTAP2_ERR_INVALID_OPTION);
  }

  // 4. up=false rejects empty allowList
  auto gaUpFalseEmpty = buildGetAssertionReq("example.com", gaCdh, nullptr, 0, true, false);
  assert(engine.handleCbor(1, gaUpFalseEmpty.data(), gaUpFalseEmpty.size(), resp, sizeof(resp), respLen, 930));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // 5. up=false with valid allowList succeeds silently with UP=0, UV=0, signCount=0, no user map
  int prevCalls = prompt.callCount;
  auto gaUpFalseOk = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(), true, false);
  assert(engine.handleCbor(1, gaUpFalseOk.data(), gaUpFalseOk.size(), resp, sizeof(resp), respLen, 940));
  assert(resp[0] == CTAP2_OK && prompt.callCount == prevCalls);
  {
    CborReader r(resp + 1, respLen - 1);
    size_t m = 0; assert(r.readMapHeader(m) && m == 3); // no key 4 (user)
    for (size_t i = 0; i < m; ++i) {
      uint64_t k = 0; assert(r.readUint(k));
      assert(k != 4);
      if (k == 2) {
        const uint8_t* ad = nullptr; size_t adLen = 0;
        assert(r.readBytes(ad, adLen) && adLen == 37);
        assert(ad[32] == 0x00);
        assert(ad[33] == 0 && ad[34] == 0 && ad[35] == 0 && ad[36] == 0);
      } else {
        assert(r.skipValue());
      }
    }
  }

  // 6. updateUserInformation rejects mismatched user.id without mutating record
  {
    uint8_t uBuf[160];
    CborWriter uw(uBuf, sizeof(uBuf));
    uw.writeMapHeader(2);
    uw.writeUint(2); uw.writeMapHeader(2);
      uw.writeText("id"); uw.writeBytes(rkCred.data(), rkCred.size());
      uw.writeText("type"); uw.writeText("public-key");
    uw.writeUint(3); uw.writeMapHeader(3);
      uw.writeText("id"); uw.writeBytes(uWrong, sizeof(uWrong));
      uw.writeText("name"); uw.writeText("mallory@example.com");
      uw.writeText("displayName"); uw.writeText("Mallory");
    // Prior silent GetAssertion bound the token to example.com; updateUserInfo requires an unbound PERM_CM token.
    assert(pin.getToken(crypto, engine, "246810", PERM_CM, nullptr, 945) == CTAP2_OK);
    auto cmUpd = buildCredMgmtReq(CM_CMD_UPDATE_USER_INFO,
                                  std::vector<uint8_t>(uBuf, uBuf + uw.length()), pin, crypto);
    assert(engine.handleCbor(1, cmUpd.data(), cmUpd.size(), resp, sizeof(resp), respLen, 950));
    assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);
    assert(strcmp(store.rks[0].userName, "alice@example.com") == 0);
  }

  // 7. clearAuthAndSessionCaches invalidates pinToken and rotates ECDH without reopening reset window
  engine.tick(12000);
  auto pubXPreClear = getDevPubX();
  engine.clearAuthAndSessionCaches();
  auto pubXPostClear = getDevPubX();
  assert(pubXPreClear != pubXPostClear);
  auto staleGa = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                      false, true, &gaPin, 2);
  assert(engine.handleCbor(1, staleGa.data(), staleGa.size(), resp, sizeof(resp), respLen, 12100));
  assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);
  uint8_t resetReq[1] = {CTAP2_CMD_RESET};
  assert(engine.handleCbor(1, resetReq, 1, resp, sizeof(resp), respLen, 500));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

  // 8. Invalid pinProto returns PIN_AUTH_INVALID even when no pinToken is active
  auto badMc = buildMakeCredReq("example.com", regCdh, u1, 4, "alice@example.com", false,
                              nullptr, 0, &mcPin, 99);
  assert(engine.handleCbor(1, badMc.data(), badMc.size(), resp, sizeof(resp), respLen, 12200));
  assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
  auto badGa = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                    false, true, &gaPin, 99);
  assert(engine.handleCbor(1, badGa.data(), badGa.size(), resp, sizeof(resp), respLen, 12210));
  assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
  {
    uint8_t cb[64];
    CborWriter cw(cb, sizeof(cb));
    cw.writeMapHeader(3);
    cw.writeUint(1); cw.writeUint(CM_CMD_GET_CREDS_METADATA);
    cw.writeUint(3); cw.writeUint(99);
    cw.writeUint(4); cw.writeBytes(mcPin.data(), mcPin.size());
    std::vector<uint8_t> cmReq = {CTAP2_CMD_CRED_MGMT};
    cmReq.insert(cmReq.end(), cb, cb + cw.length());
    assert(engine.handleCbor(1, cmReq.data(), cmReq.size(), resp, sizeof(resp), respLen, 12220));
    assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
  }

  // 9. getPinUvAuthTokenUsingPinWithPermissions validates perms and empty permissionsRpId without spending retries
  uint8_t retriesBefore = store.retries;
  assert(pin.getToken(crypto, engine, "246810", 0x100, nullptr, 12300) == CTAP2_ERR_UNAUTHORIZED_PERMISSION);
  assert(pin.getToken(crypto, engine, "246810", PERM_ACFG, nullptr, 12310) == CTAP2_ERR_UNAUTHORIZED_PERMISSION);
  assert(pin.getToken(crypto, engine, "246810", PERM_GA, "", 12320) == CTAP2_ERR_INVALID_PARAMETER);
  assert(store.retries == retriesBefore);

  // 10. excludeList padded with 40 dummy 1B IDs still catches real 32B RK
  pin.negotiate(crypto, engine, 2);
  assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA | PERM_CM, nullptr, 12400) == CTAP2_OK);
  {
    auto padPin = pin.mac(crypto, pin.token, regCdh, 32);
    uint8_t eb[1536];
    CborWriter ew(eb, sizeof(eb));
    ew.writeMapHeader(7);
    ew.writeUint(1); ew.writeBytes(regCdh, 32);
    ew.writeUint(2); ew.writeMapHeader(1); ew.writeText("id"); ew.writeText("example.com");
    ew.writeUint(3); ew.writeMapHeader(2); ew.writeText("id"); ew.writeBytes(u1, 4); ew.writeText("name"); ew.writeText("alice@example.com");
    ew.writeUint(4); ew.writeArrayHeader(1); ew.writeMapHeader(2); ew.writeText("alg"); ew.writeInt(-7); ew.writeText("type"); ew.writeText("public-key");
    ew.writeUint(5); ew.writeArrayHeader(41);
    uint8_t dummy[1] = {0xAA};
    for (int i = 0; i < 40; ++i) {
      ew.writeMapHeader(2); ew.writeText("id"); ew.writeBytes(dummy, 1); ew.writeText("type"); ew.writeText("public-key");
    }
    ew.writeMapHeader(2); ew.writeText("id"); ew.writeBytes(rkCred.data(), rkCred.size()); ew.writeText("type"); ew.writeText("public-key");
    ew.writeUint(8); ew.writeBytes(padPin.data(), padPin.size());
    ew.writeUint(9); ew.writeUint(2);
    assert(ew.ok());
    std::vector<uint8_t> mcPad = {CTAP2_CMD_MAKE_CREDENTIAL};
    mcPad.insert(mcPad.end(), eb, eb + ew.length());
    assert(engine.handleCbor(1, mcPad.data(), mcPad.size(), resp, sizeof(resp), respLen, 12410));
    assert(resp[0] == CTAP2_ERR_CREDENTIAL_EXCLUDED);
  }

  // 11. setLocked(true) allows only GetInfo & read-only ClientPIN, wipes pinToken, then unlocks cleanly
  engine.setLocked(true);
  uint8_t giReq[1] = {CTAP2_CMD_GET_INFO};
  assert(engine.handleCbor(1, giReq, 1, resp, sizeof(resp), respLen, 12500) && resp[0] == CTAP2_OK);
  {
    uint8_t rb[16];
    CborWriter rw(rb, sizeof(rb));
    rw.writeMapHeader(2); rw.writeUint(1); rw.writeUint(2); rw.writeUint(2); rw.writeUint(PIN_CMD_GET_RETRIES);
    std::vector<uint8_t> gr = {CTAP2_CMD_CLIENT_PIN}; gr.insert(gr.end(), rb, rb + rw.length());
    assert(engine.handleCbor(1, gr.data(), gr.size(), resp, sizeof(resp), respLen, 12510) && resp[0] == CTAP2_OK);
  }
  assert(getDevPubX().size() == 32);
  assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 12520) == CTAP2_ERR_NOT_ALLOWED);
  auto lockedSilent = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(), true, false);
  assert(engine.handleCbor(1, lockedSilent.data(), lockedSilent.size(), resp, sizeof(resp), respLen, 12530));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
  auto lockedCm = buildCredMgmtReq(CM_CMD_GET_CREDS_METADATA, {}, pin, crypto);
  assert(engine.handleCbor(1, lockedCm.data(), lockedCm.size(), resp, sizeof(resp), respLen, 12540));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
  assert(engine.handleCbor(1, resetReq, 1, resp, sizeof(resp), respLen, 500));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
  engine.setLocked(false);
  auto postUnlockStale = buildCredMgmtReq(CM_CMD_GET_CREDS_METADATA, {}, pin, crypto);
  assert(engine.handleCbor(1, postUnlockStale.data(), postUnlockStale.size(), resp, sizeof(resp), respLen, 12550));
  assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);
  assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 12560) == CTAP2_OK);

  // 12. Fail closed when setPinRetries fails on both getPinToken and changePin
  {
    pin.negotiate(crypto, engine, 2);
    store.failSetPinRetries = true;
    uint8_t prevRetries = store.retries;
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 12600) == CTAP2_ERR_OTHER);
    assert(pin.changePin(crypto, engine, "246810", "135790", 12610) == CTAP2_ERR_OTHER);
    assert(store.retries == prevRetries);
    store.failSetPinRetries = false;
    pin.negotiate(crypto, engine, 2);
    // Valid PIN must fail if resetting retries to PIN_MAX_RETRIES fails to persist,
    // and must restore the previous retry count (e.g. 1) instead of locking out at 0.
    store.retries = 1;
    store.failSetPinRetriesOnVal = PIN_MAX_RETRIES;
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 12615) == CTAP2_ERR_OTHER);
    assert(store.retries == 1);
    store.failSetPinRetriesOnVal = -1;
    pin.negotiate(crypto, engine, 2);
    // Valid old PIN + policy-violating new PIN (<4 chars) must reset retries to PIN_MAX_RETRIES
    assert(pin.changePin(crypto, engine, "246810", "12", 12617) == CTAP2_ERR_PIN_POLICY_VIOLATION);
    assert(store.retries == PIN_MAX_RETRIES);
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 12620) == CTAP2_OK);
    // pinProto=258 must NOT wrap to 2 via uint8_t truncation
    auto mpWrap = pin.mac(crypto, pin.token, regCdh, 32);
    uint8_t wb[320];
    CborWriter ww(wb, sizeof(wb));
    ww.writeMapHeader(6);
    ww.writeUint(1); ww.writeBytes(regCdh, 32);
    ww.writeUint(2); ww.writeMapHeader(1); ww.writeText("id"); ww.writeText("wrap.example.com");
    ww.writeUint(3); ww.writeMapHeader(2); ww.writeText("id"); ww.writeBytes(u1, 4); ww.writeText("name"); ww.writeText("w");
    ww.writeUint(4); ww.writeArrayHeader(1); ww.writeMapHeader(2); ww.writeText("alg"); ww.writeInt(-7); ww.writeText("type"); ww.writeText("public-key");
    ww.writeUint(8); ww.writeBytes(mpWrap.data(), mpWrap.size());
    ww.writeUint(9); ww.writeUint(258);
    std::vector<uint8_t> wrapReq = {CTAP2_CMD_MAKE_CREDENTIAL};
    wrapReq.insert(wrapReq.end(), wb, wb + ww.length());
    assert(engine.handleCbor(1, wrapReq.data(), wrapReq.size(), resp, sizeof(resp), respLen, 12625));
    assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
  }

  // 12b. MakeCredential accepts explicit options.up=true; rejects options.up=false
  {
    auto mp = pin.mac(crypto, pin.token, regCdh, 32);
    auto upTrue = buildMakeCredReq("upopt.example.com", regCdh, u1, 4, "up@example.com", false,
                                   nullptr, 0, &mp, 2, 0, -7, true, false);
    assert(engine.handleCbor(1, upTrue.data(), upTrue.size(), resp, sizeof(resp), respLen, 12630));
    assert(resp[0] == CTAP2_OK);

    uint8_t buf[256];
    CborWriter w(buf, sizeof(buf));
    w.writeMapHeader(5);
    w.writeUint(1); w.writeBytes(regCdh, 32);
    w.writeUint(2); w.writeMapHeader(1); w.writeText("id"); w.writeText("upopt.example.com");
    w.writeUint(3); w.writeMapHeader(2); w.writeText("id"); w.writeBytes(u1, 4); w.writeText("name"); w.writeText("up");
    w.writeUint(4); w.writeArrayHeader(1); w.writeMapHeader(2); w.writeText("alg"); w.writeInt(-7); w.writeText("type"); w.writeText("public-key");
    w.writeUint(7); w.writeMapHeader(1); w.writeText("up"); w.writeBool(false);
    std::vector<uint8_t> upFalse = {CTAP2_CMD_MAKE_CREDENTIAL};
    upFalse.insert(upFalse.end(), buf, buf + w.length());
    assert(engine.handleCbor(1, upFalse.data(), upFalse.size(), resp, sizeof(resp), respLen, 12631));
    assert(resp[0] == CTAP2_ERR_INVALID_OPTION);
  }

  // 12c. GetAssertion without UV (up=true, uv=false) on credProtect=1 RK omits user.name/displayName
  {
    auto gaNoUv = buildGetAssertionReq("example.com", gaCdh, nullptr, 0, false, true);
    assert(engine.handleCbor(1, gaNoUv.data(), gaNoUv.size(), resp, sizeof(resp), respLen, 12640));
    assert(resp[0] == CTAP2_OK);
    CborReader r(resp + 1, respLen - 1);
    size_t m = 0; assert(r.readMapHeader(m));
    bool sawUser = false;
    for (size_t i = 0; i < m; ++i) {
      uint64_t k = 0; assert(r.readUint(k));
      if (k == 4) {
        size_t um = 0; assert(r.readMapHeader(um));
        assert(um == 1);
        const char* uk = nullptr; size_t ukl = 0;
        assert(r.readText(uk, ukl) && CborReader::textEquals(uk, ukl, "id"));
        const uint8_t* ub = nullptr; size_t ubl = 0;
        assert(r.readBytes(ub, ubl) && ubl == 4);
        sawUser = true;
      } else {
        assert(r.skipValue());
      }
    }
    assert(sawUser);
  }

  // 13. Discoverable GetAssertion/GetNextAssertion returns all matching RKs (>8) with valid signatures
  {
    store.maxRk = 64;
    for (int i = 0; i < 10; ++i) {
      uint8_t uid[4] = {0x50, 0x00, 0x00, static_cast<uint8_t>(i)};
      char uname[32];
      snprintf(uname, sizeof(uname), "user%d@many.example.com", i);
      assert(pin.getToken(crypto, engine, "246810", PERM_MC, nullptr, 12700 + i * 2) == CTAP2_OK);
      auto mp = pin.mac(crypto, pin.token, regCdh, 32);
      auto req = buildMakeCredReq("many.example.com", regCdh, uid, 4, uname, true,
                                  nullptr, 0, &mp, 2, 1, -7, false, true);
      assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, 12701 + i * 2));
      assert(resp[0] == CTAP2_OK);
    }

    auto verifyAndGetCredId = [&](const uint8_t* rbuf, size_t rlen, bool expectCount10) -> std::vector<uint8_t> {
      assert(rbuf[0] == CTAP2_OK);
      CborReader r(rbuf + 1, rlen - 1);
      size_t m = 0; assert(r.readMapHeader(m));
      std::vector<uint8_t> credId, authData, sig;
      uint64_t numCreds = 1;
      for (size_t i = 0; i < m; ++i) {
        uint64_t k = 0; assert(r.readUint(k));
        if (k == 1) {
          size_t cm = 0; assert(r.readMapHeader(cm));
          for (size_t j = 0; j < cm; ++j) {
            const char* tk = nullptr; size_t tkl = 0; assert(r.readText(tk, tkl));
            if (tkl == 2 && memcmp(tk, "id", 2) == 0) {
              const uint8_t* p = nullptr; size_t l = 0; assert(r.readBytes(p, l));
              credId.assign(p, p + l);
            } else {
              assert(r.skipValue());
            }
          }
        } else if (k == 2) {
          const uint8_t* p = nullptr; size_t l = 0; assert(r.readBytes(p, l));
          authData.assign(p, p + l);
        } else if (k == 3) {
          const uint8_t* p = nullptr; size_t l = 0; assert(r.readBytes(p, l));
          sig.assign(p, p + l);
        } else if (k == 5) {
          assert(r.readUint(numCreds));
        } else {
          assert(r.skipValue());
        }
      }
      if (expectCount10) assert(numCreds == 10);
      assert(credId.size() == FIDO_RK_CRED_ID_LEN);
      // Verify ES256 signature against matching RK in store
      bool matched = false;
      for (const auto& rk : store.rks) {
        if (memcmp(rk.credId, credId.data(), FIDO_RK_CRED_ID_LEN) == 0) {
          uint8_t px[32], py[32], digest[32];
          std::vector<uint8_t> signedData = authData;
          signedData.insert(signedData.end(), gaCdh, gaCdh + 32);
          assert(crypto.p256PublicFromPrivate(rk.privKey, px, py));
          assert(crypto.sha256(signedData.data(), signedData.size(), digest));
          assert(crypto.p256EcdsaVerifyDer(px, py, digest, sig.data(), sig.size()));
          matched = true;
          break;
        }
      }
      assert(matched);
      return credId;
    };

    std::vector<std::vector<uint8_t>> seen;
    auto gaMany = buildGetAssertionReq("many.example.com", gaCdh, nullptr, 0, false, true);
    assert(engine.handleCbor(1, gaMany.data(), gaMany.size(), resp, sizeof(resp), respLen, 12800));
    seen.push_back(verifyAndGetCredId(resp, respLen, true));

    uint8_t nextReq[1] = {CTAP2_CMD_GET_NEXT_ASSERTION};
    for (int i = 1; i < 10; ++i) {
      assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, 12800 + i));
      auto cid = verifyAndGetCredId(resp, respLen, false);
      for (const auto& prev : seen) assert(prev != cid);
      seen.push_back(cid);
    }
    assert(seen.size() == 10);
    assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, 12820));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
  }

  // 14. Multi-match allowList (2 RKs + 1 stateless + 1 duplicate + 1 foreign ID) returns all 3 unique creds
  {
    auto makeOne = [&](const char* rpId, const uint8_t uid[4], const char* uname, bool rk, uint8_t flags, uint32_t ts) {
      assert(pin.getToken(crypto, engine, "246810", PERM_MC, nullptr, ts - 1U) == CTAP2_OK);
      auto mp = pin.mac(crypto, pin.token, regCdh, 32);
      auto req = buildMakeCredReq(rpId, regCdh, uid, 4, uname, rk,
                                  nullptr, 0, &mp, 2, 1, -7, false, true);
      assert(engine.handleCbor(1, req.data(), req.size(), resp, sizeof(resp), respLen, ts));
      return extractCredIdFromMakeResp(resp, respLen, flags);
    };
    const uint8_t uA[4] = {0x61, 0, 0, 1}, uB[4] = {0x61, 0, 0, 2}, uC[4] = {0x61, 0, 0, 3};
    auto idRk1 = makeOne("allow.example.com", uA, "a@allow.example.com", true, 0xC5, 12900);
    auto idSl  = makeOne("allow.example.com", uB, "b@allow.example.com", false, 0xC5, 12902);
    auto idRk2 = makeOne("allow.example.com", uC, "c@allow.example.com", true, 0xC5, 12904);
    uint8_t foreign[16] = {0xFE, 0xED};

    uint8_t ab[512];
    CborWriter aw(ab, sizeof(ab));
    aw.writeMapHeader(3);
    aw.writeUint(1); aw.writeText("allow.example.com");
    aw.writeUint(2); aw.writeBytes(gaCdh, 32);
    aw.writeUint(3); aw.writeArrayHeader(5);
      aw.writeMapHeader(2); aw.writeText("id"); aw.writeBytes(idRk1.data(), idRk1.size()); aw.writeText("type"); aw.writeText("public-key");
      aw.writeMapHeader(2); aw.writeText("id"); aw.writeBytes(foreign, sizeof(foreign)); aw.writeText("type"); aw.writeText("public-key");
      aw.writeMapHeader(2); aw.writeText("id"); aw.writeBytes(idSl.data(), idSl.size()); aw.writeText("type"); aw.writeText("public-key");
      aw.writeMapHeader(2); aw.writeText("id"); aw.writeBytes(idRk1.data(), idRk1.size()); aw.writeText("type"); aw.writeText("public-key"); // duplicate
      aw.writeMapHeader(2); aw.writeText("id"); aw.writeBytes(idRk2.data(), idRk2.size()); aw.writeText("type"); aw.writeText("public-key");
    std::vector<uint8_t> gaReq = {CTAP2_CMD_GET_ASSERTION};
    gaReq.insert(gaReq.end(), ab, ab + aw.length());

    auto parseAssertCred = [&](const uint8_t* rbuf, size_t rlen, bool expectCount3) -> std::vector<uint8_t> {
      assert(rbuf[0] == CTAP2_OK);
      CborReader r(rbuf + 1, rlen - 1);
      size_t m = 0; assert(r.readMapHeader(m));
      std::vector<uint8_t> cid;
      uint64_t nc = 1;
      for (size_t i = 0; i < m; ++i) {
        uint64_t k = 0; assert(r.readUint(k));
        if (k == 1) {
          size_t cm = 0; assert(r.readMapHeader(cm));
          for (size_t j = 0; j < cm; ++j) {
            const char* tk = nullptr; size_t tkl = 0; assert(r.readText(tk, tkl));
            if (tkl == 2 && memcmp(tk, "id", 2) == 0) {
              const uint8_t* p = nullptr; size_t l = 0; assert(r.readBytes(p, l));
              cid.assign(p, p + l);
            } else assert(r.skipValue());
          }
        } else if (k == 5) assert(r.readUint(nc));
        else assert(r.skipValue());
      }
      if (expectCount3) assert(nc == 3);
      return cid;
    };

    assert(engine.handleCbor(1, gaReq.data(), gaReq.size(), resp, sizeof(resp), respLen, 12910));
    auto c1 = parseAssertCred(resp, respLen, true);
    uint8_t nextReq[1] = {CTAP2_CMD_GET_NEXT_ASSERTION};
    assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, 12911));
    auto c2 = parseAssertCred(resp, respLen, false);
    assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, 12912));
    auto c3 = parseAssertCred(resp, respLen, false);
    assert(c1 == idRk1 && c2 == idSl && c3 == idRk2);
    assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, 12913));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
  }

  // 15. Proactive tick() expiration prevents 24.85-day signed int32 wraparound re-validation
  {
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 13000) == CTAP2_OK);
    auto gaPinTick = pin.mac(crypto, pin.token, gaCdh, 32);
    // Initial-use deadline: unused token expires after 30s
    auto gaTickSilent = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                             true, false, &gaPinTick, 2);
    engine.tick(13000U + PIN_TOKEN_INITIAL_USE_MS);
    assert(engine.handleCbor(1, gaTickSilent.data(), gaTickSilent.size(), resp, sizeof(resp), respLen,
                             13000U + PIN_TOKEN_INITIAL_USE_MS));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // Once used (silent probe marks pinTokenInUse_), full 300s TTL applies until tick() expires it
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 13000) == CTAP2_OK);
    gaPinTick = pin.mac(crypto, pin.token, gaCdh, 32);
    gaTickSilent = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                        true, false, &gaPinTick, 2);
    assert(engine.handleCbor(1, gaTickSilent.data(), gaTickSilent.size(), resp, sizeof(resp), respLen, 13005U));
    assert(resp[0] == CTAP2_OK);
    // Use silent probe (optUp=false) so PERM_GA stays active and tick() is what expires it
    engine.tick(13000U + PIN_TOKEN_TTL_MS - 1U);
    assert(engine.handleCbor(1, gaTickSilent.data(), gaTickSilent.size(), resp, sizeof(resp), respLen,
                             13000U + PIN_TOKEN_TTL_MS - 1U));
    assert(resp[0] == CTAP2_OK);

    engine.tick(13000U + PIN_TOKEN_TTL_MS);
    uint32_t wrappedPinNow = 13000U + PIN_TOKEN_TTL_MS + 0x80000000UL;
    assert(engine.handleCbor(1, gaTickSilent.data(), gaTickSilent.size(), resp, sizeof(resp), respLen,
                             wrappedPinNow));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // Multi-match GetNextAssertion queue cleared proactively by tick()
    auto gaManyTick = buildGetAssertionReq("many.example.com", gaCdh, nullptr, 0, false, true);
    assert(engine.handleCbor(1, gaManyTick.data(), gaManyTick.size(), resp, sizeof(resp), respLen, 14000U));
    assert(resp[0] == CTAP2_OK);
    engine.tick(14000U + NEXT_ASSERT_TTL_MS);
    uint32_t wrappedGaNow = 14000U + NEXT_ASSERT_TTL_MS + 0x80000000UL;
    uint8_t nextReq[1] = {CTAP2_CMD_GET_NEXT_ASSERTION};
    assert(engine.handleCbor(1, nextReq, 1, resp, sizeof(resp), respLen, wrappedGaNow));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

    // CredentialManagement enumeration cursor cleared when pinToken expires in tick()
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_CM, nullptr, 14100U) == CTAP2_OK);
    auto cmBegin = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_BEGIN, {}, pin, crypto);
    assert(engine.handleCbor(1, cmBegin.data(), cmBegin.size(), resp, sizeof(resp), respLen, 14105U));
    assert(resp[0] == CTAP2_OK);
    engine.tick(14100U + PIN_TOKEN_TTL_MS);
    uint8_t cmNextBuf[16];
    CborWriter cmnw(cmNextBuf, sizeof(cmNextBuf));
    cmnw.writeMapHeader(1); cmnw.writeUint(1); cmnw.writeUint(CM_CMD_ENUMERATE_RPS_NEXT);
    std::vector<uint8_t> cmNext = {CTAP2_CMD_CRED_MGMT};
    cmNext.insert(cmNext.end(), cmNextBuf, cmNextBuf + cmnw.length());
    assert(engine.handleCbor(1, cmNext.data(), cmNext.size(), resp, sizeof(resp), respLen,
                             14100U + PIN_TOKEN_TTL_MS + 1U));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
  }

  // 16. Reject duplicate/out-of-order uint keys, duplicate COSE keys, and duplicate text keys
  {
    // Out-of-order uint keys (2 before 1) in GetAssertion
    uint8_t b1[128];
    CborWriter w1(b1, sizeof(b1));
    w1.writeMapHeader(2);
    w1.writeUint(2); w1.writeBytes(gaCdh, 32);
    w1.writeUint(1); w1.writeText("example.com");
    std::vector<uint8_t> rOutOfOrder = {CTAP2_CMD_GET_ASSERTION};
    rOutOfOrder.insert(rOutOfOrder.end(), b1, b1 + w1.length());
    assert(engine.handleCbor(1, rOutOfOrder.data(), rOutOfOrder.size(), resp, sizeof(resp), respLen, 14500));
    assert(resp[0] == CTAP2_ERR_INVALID_CBOR);

    // Duplicate uint key (1 twice) in GetAssertion
    uint8_t b2[128];
    CborWriter w2(b2, sizeof(b2));
    w2.writeMapHeader(2);
    w2.writeUint(1); w2.writeText("a.com");
    w2.writeUint(1); w2.writeText("b.com");
    std::vector<uint8_t> rDupUint = {CTAP2_CMD_GET_ASSERTION};
    rDupUint.insert(rDupUint.end(), b2, b2 + w2.length());
    assert(engine.handleCbor(1, rDupUint.data(), rDupUint.size(), resp, sizeof(resp), respLen, 14501));
    assert(resp[0] == CTAP2_ERR_INVALID_CBOR);

    // Duplicate text key ("up" twice in GetAssertion options)
    uint8_t b3[128];
    CborWriter w3(b3, sizeof(b3));
    w3.writeMapHeader(3);
    w3.writeUint(1); w3.writeText("example.com");
    w3.writeUint(2); w3.writeBytes(gaCdh, 32);
    w3.writeUint(5); w3.writeMapHeader(2);
      w3.writeText("up"); w3.writeBool(true);
      w3.writeText("up"); w3.writeBool(false);
    std::vector<uint8_t> rDupText = {CTAP2_CMD_GET_ASSERTION};
    rDupText.insert(rDupText.end(), b3, b3 + w3.length());
    assert(engine.handleCbor(1, rDupText.data(), rDupText.size(), resp, sizeof(resp), respLen, 14502));
    assert(resp[0] == CTAP2_ERR_INVALID_CBOR);

    // Duplicate COSE key in ClientPIN peer key agreement map
    uint8_t b4[160];
    CborWriter w4(b4, sizeof(b4));
    uint8_t z32[32] = {0};
    w4.writeMapHeader(3);
    w4.writeUint(1); w4.writeUint(2);
    w4.writeUint(2); w4.writeUint(PIN_CMD_SET_PIN);
    w4.writeUint(3); w4.writeMapHeader(5);
      w4.writeInt(1);  w4.writeInt(2);
      w4.writeInt(-1); w4.writeInt(1);
      w4.writeInt(-2); w4.writeBytes(z32, 32);
      w4.writeInt(-2); w4.writeBytes(z32, 32);
      w4.writeInt(-3); w4.writeBytes(z32, 32);
    std::vector<uint8_t> rDupCose = {CTAP2_CMD_CLIENT_PIN};
    rDupCose.insert(rDupCose.end(), b4, b4 + w4.length());
    assert(engine.handleCbor(1, rDupCose.data(), rDupCose.size(), resp, sizeof(resp), respLen, 14503));
    assert(resp[0] == CTAP2_ERR_INVALID_PARAMETER);
  }

  // 17. >64B RP IDs keep full rpId in RK record (for backup round-trip) and tail-truncate on OLED prompt
  {
    const char* longRp = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.accounts.google.com.evil.example";
    assert(strlen(longRp) > 64);
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_MC, nullptr, 15000U) == CTAP2_OK);
    auto mpLong = pin.mac(crypto, pin.token, regCdh, 32);
    const uint8_t uLong[4] = {0x77, 0x01, 0x02, 0x03};
    auto mcLong = buildMakeCredReq(longRp, regCdh, uLong, 4, "spoof@evil.example", true,
                                   nullptr, 0, &mpLong, 2, 1, -7, false, true);
    assert(engine.handleCbor(1, mcLong.data(), mcLong.size(), resp, sizeof(resp), respLen, 15010U));
    auto longCred = extractCredIdFromMakeResp(resp, respLen, 0xC5);
    ResidentKeyRecord storedLong;
    uint8_t longRpHash[32] = {0};
    assert(crypto.sha256(reinterpret_cast<const uint8_t*>(longRp), strlen(longRp), longRpHash));
    assert(store.findResidentKeyByCredId(longRpHash, longCred.data(), longCred.size(), storedLong));
    assert(strcmp(storedLong.rpId, longRp) == 0);
    assert(strncmp(prompt.lastRp, "..", 2) == 0);
    size_t plen = strlen(prompt.lastRp);
    const char* suffix = ".evil.example";
    assert(plen >= strlen(suffix) &&
           strcmp(prompt.lastRp + plen - strlen(suffix), suffix) == 0);
    storedLong.wipeSecrets();

    // Embedded NUL / control chars in rpId or user fields must be rejected
    const char nulRp[] = "github.com\0.attacker.invalid";
    const size_t nulRpLen = sizeof(nulRp) - 1;
    uint8_t mb[256];
    CborWriter mw(mb, sizeof(mb));
    mw.writeMapHeader(4);
    mw.writeUint(1); mw.writeBytes(regCdh, 32);
    mw.writeUint(2); mw.writeMapHeader(1); mw.writeText("id"); mw.writeText(nulRp, nulRpLen);
    mw.writeUint(3); mw.writeMapHeader(2); mw.writeText("id"); mw.writeBytes(uLong, 4); mw.writeText("name"); mw.writeText("a@b");
    mw.writeUint(4); mw.writeArrayHeader(1); mw.writeMapHeader(2); mw.writeText("alg"); mw.writeInt(-7); mw.writeText("type"); mw.writeText("public-key");
    std::vector<uint8_t> rNulMc = {CTAP2_CMD_MAKE_CREDENTIAL};
    rNulMc.insert(rNulMc.end(), mb, mb + mw.length());
    assert(engine.handleCbor(1, rNulMc.data(), rNulMc.size(), resp, sizeof(resp), respLen, 15020U));
    assert(resp[0] == CTAP2_ERR_INVALID_PARAMETER);

    uint8_t gb[128];
    CborWriter gw(gb, sizeof(gb));
    gw.writeMapHeader(2);
    gw.writeUint(1); gw.writeText(nulRp, nulRpLen);
    gw.writeUint(2); gw.writeBytes(gaCdh, 32);
    std::vector<uint8_t> rNulGa = {CTAP2_CMD_GET_ASSERTION};
    rNulGa.insert(rNulGa.end(), gb, gb + gw.length());
    assert(engine.handleCbor(1, rNulGa.data(), rNulGa.size(), resp, sizeof(resp), respLen, 15021U));
    assert(resp[0] == CTAP2_ERR_INVALID_PARAMETER);

    const char ctrlUser[] = "alice\0evil";
    CborWriter muw(mb, sizeof(mb));
    muw.writeMapHeader(4);
    muw.writeUint(1); muw.writeBytes(regCdh, 32);
    muw.writeUint(2); muw.writeMapHeader(1); muw.writeText("id"); muw.writeText("example.com");
    muw.writeUint(3); muw.writeMapHeader(2); muw.writeText("id"); muw.writeBytes(uLong, 4); muw.writeText("name"); muw.writeText(ctrlUser, sizeof(ctrlUser) - 1);
    muw.writeUint(4); muw.writeArrayHeader(1); muw.writeMapHeader(2); muw.writeText("alg"); muw.writeInt(-7); muw.writeText("type"); muw.writeText("public-key");
    std::vector<uint8_t> rCtrlUser = {CTAP2_CMD_MAKE_CREDENTIAL};
    rCtrlUser.insert(rCtrlUser.end(), mb, mb + muw.length());
    assert(engine.handleCbor(1, rCtrlUser.data(), rCtrlUser.size(), resp, sizeof(resp), respLen, 15022U));
    assert(resp[0] == CTAP2_ERR_INVALID_PARAMETER);
  }

  // 18. CTAP2.1 pinUvAuthToken lifecycle: lockout wipe, initial-use deadline,
  //     first-use RP binding, and UP permission consumption (approved & denied)
  {
    const uint8_t uLife[4] = {0x88, 0x01, 0x02, 0x03};
    // 18a. 3-strike temp lockout on GET_PIN_TOKEN clears active token immediately
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 16000U) == CTAP2_OK);
    auto savedGaMac = pin.mac(crypto, pin.token, gaCdh, 32);
    assert(pin.getToken(crypto, engine, "999999", PERM_GA, nullptr, 16001U) == CTAP2_ERR_PIN_INVALID);
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "999999", PERM_GA, nullptr, 16002U) == CTAP2_ERR_PIN_INVALID);
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "999999", PERM_GA, nullptr, 16003U) == CTAP2_ERR_PIN_AUTH_BLOCKED);
    auto afterTempLock = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                              false, true, &savedGaMac, 2);
    assert(engine.handleCbor(1, afterTempLock.data(), afterTempLock.size(), resp, sizeof(resp), respLen, 16004U));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // 18b. 3-strike temp lockout on CHANGE_PIN clears active token immediately
    engine.onPowerCycle();
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 100U) == CTAP2_OK);
    savedGaMac = pin.mac(crypto, pin.token, gaCdh, 32);
    afterTempLock = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                         false, true, &savedGaMac, 2);
    assert(pin.changePin(crypto, engine, "999999", "135790", 101U) == CTAP2_ERR_PIN_INVALID);
    pin.negotiate(crypto, engine, 2);
    assert(pin.changePin(crypto, engine, "999999", "135790", 102U) == CTAP2_ERR_PIN_INVALID);
    pin.negotiate(crypto, engine, 2);
    assert(pin.changePin(crypto, engine, "999999", "135790", 103U) == CTAP2_ERR_PIN_AUTH_BLOCKED);
    assert(engine.handleCbor(1, afterTempLock.data(), afterTempLock.size(), resp, sizeof(resp), respLen, 104U));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // 18c. Permanent lockout (retries == 0) on GET_PIN_TOKEN clears active token immediately
    engine.onPowerCycle();
    store.retries = 1;
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 200U) == CTAP2_OK);
    savedGaMac = pin.mac(crypto, pin.token, gaCdh, 32);
    afterTempLock = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                         false, true, &savedGaMac, 2);
    store.retries = 1;
    assert(pin.getToken(crypto, engine, "999999", PERM_GA, nullptr, 201U) == CTAP2_ERR_PIN_BLOCKED);
    assert(engine.handleCbor(1, afterTempLock.data(), afterTempLock.size(), resp, sizeof(resp), respLen, 202U));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // Restore retries for remaining tests & test permanent lockout on CHANGE_PIN
    store.retries = 1;
    engine.onPowerCycle();
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 300U) == CTAP2_OK);
    savedGaMac = pin.mac(crypto, pin.token, gaCdh, 32);
    afterTempLock = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                         false, true, &savedGaMac, 2);
    store.retries = 1;
    assert(pin.changePin(crypto, engine, "999999", "135790", 301U) == CTAP2_ERR_PIN_BLOCKED);
    assert(engine.handleCbor(1, afterTempLock.data(), afterTempLock.size(), resp, sizeof(resp), respLen, 302U));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);
    store.retries = PIN_MAX_RETRIES;
    engine.onPowerCycle();

    // 18d. 30s initial-use deadline on unbound token
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 1000U) == CTAP2_OK);
    auto deadMac = pin.mac(crypto, pin.token, gaCdh, 32);
    auto deadReq = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                        true, false, &deadMac, 2);
    assert(engine.handleCbor(1, deadReq.data(), deadReq.size(), resp, sizeof(resp), respLen,
                             1000U + PIN_TOKEN_INITIAL_USE_MS));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // 18e. First-use RP binding (legacy getPinToken without rpId) + silent probe preserves GA for same RP
    pin.negotiate(crypto, engine, 2);
    assert(pin.getToken(crypto, engine, "246810", 0, nullptr, 1095U) == CTAP2_OK);
    auto bindMac = pin.mac(crypto, pin.token, gaCdh, 32);
    auto silentA = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                        true, false, &bindMac, 2);
    assert(engine.handleCbor(1, silentA.data(), silentA.size(), resp, sizeof(resp), respLen, 1100U));
    assert(resp[0] == CTAP2_OK);
    auto crossRp = buildGetAssertionReq("other.example", gaCdh, nullptr, 0,
                                        false, true, &bindMac, 2);
    assert(engine.handleCbor(1, crossRp.data(), crossRp.size(), resp, sizeof(resp), respLen, 1105U));
    assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
    auto upSameRp = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                         false, true, &bindMac, 2);
    assert(engine.handleCbor(1, upSameRp.data(), upSameRp.size(), resp, sizeof(resp), respLen, 1110U));
    assert(resp[0] == CTAP2_OK);
    // UP cleared PERM_MC | PERM_GA -> reusing token must fail
    assert(engine.handleCbor(1, upSameRp.data(), upSameRp.size(), resp, sizeof(resp), respLen, 1115U));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // 18f. PERM_MC | PERM_CM (no rpId): MC binds to rpA & clears MC/GA, leaves CM scoped to rpA
    assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_CM, nullptr, 1200U) == CTAP2_OK);
    auto mcCmMac = pin.mac(crypto, pin.token, regCdh, 32);
    auto mcBind = buildMakeCredReq("many.example.com", regCdh, uLife, 4, "life@many.example.com", true,
                                   nullptr, 0, &mcCmMac, 2, 1, -7, false, true);
    assert(engine.handleCbor(1, mcBind.data(), mcBind.size(), resp, sizeof(resp), respLen, 1205U));
    assert(resp[0] == CTAP2_OK);
    // Second MC rejected because PERM_MC was cleared (PERM_CM remains)
    assert(engine.handleCbor(1, mcBind.data(), mcBind.size(), resp, sizeof(resp), respLen, 1210U));
    assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
    // Unscoped enumerateRPsBegin rejected because token is now bound to many.example.com
    auto cmRps = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_BEGIN, {}, pin, crypto);
    assert(engine.handleCbor(1, cmRps.data(), cmRps.size(), resp, sizeof(resp), respLen, 1215U));
    assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
    // Scoped enumerateCredentialsBegin for many.example.com succeeds
    uint8_t manyHash[32] = {0};
    assert(crypto.sha256(reinterpret_cast<const uint8_t*>("many.example.com"), strlen("many.example.com"), manyHash));
    uint8_t cmParamBuf[40];
    CborWriter cmpw(cmParamBuf, sizeof(cmParamBuf));
    cmpw.writeMapHeader(1); cmpw.writeUint(1); cmpw.writeBytes(manyHash, 32);
    auto cmCreds = buildCredMgmtReq(CM_CMD_ENUMERATE_CREDS_BEGIN,
                                    std::vector<uint8_t>(cmParamBuf, cmParamBuf + cmpw.length()), pin, crypto);
    assert(engine.handleCbor(1, cmCreds.data(), cmCreds.size(), resp, sizeof(resp), respLen, 1220U));
    assert(resp[0] == CTAP2_OK);

    // 18g. Denied UP also consumes PERM_MC | PERM_GA
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 1300U) == CTAP2_OK);
    auto denyMac = pin.mac(crypto, pin.token, gaCdh, 32);
    auto denyReq = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                        false, true, &denyMac, 2);
    prompt.nextResult = UpResult::DENIED;
    assert(engine.handleCbor(1, denyReq.data(), denyReq.size(), resp, sizeof(resp), respLen, 1305U));
    assert(resp[0] == CTAP2_ERR_OPERATION_DENIED);
    prompt.nextResult = UpResult::APPROVED;
    assert(engine.handleCbor(1, denyReq.data(), denyReq.size(), resp, sizeof(resp), respLen, 1310U));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // 18h (#8 pinned behavior): unbound token binds & marks inUse on MAC match even when GA fails downstream (NO_CREDENTIALS)
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 1400U) == CTAP2_OK);
    auto missMac = pin.mac(crypto, pin.token, gaCdh, 32);
    auto missGa = buildGetAssertionReq("missing.example", gaCdh, nullptr, 0,
                                       false, true, &missMac, 2);
    assert(engine.handleCbor(1, missGa.data(), missGa.size(), resp, sizeof(resp), respLen, 1405U));
    assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);
    auto crossAfterMiss = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                               true, false, &missMac, 2);
    assert(engine.handleCbor(1, crossAfterMiss.data(), crossAfterMiss.size(), resp, sizeof(resp), respLen, 1410U));
    assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
    // Past 30s initial-use window, token is still active (inUse=true) and bound to missing.example
    assert(engine.handleCbor(1, missGa.data(), missGa.size(), resp, sizeof(resp), respLen,
                             1400U + PIN_TOKEN_INITIAL_USE_MS + 100U));
    assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

    // 18i (#9 pinned behavior): unbound PERM_CM first use extends past 30s (within 300s) and stays unbound
    assert(pin.getToken(crypto, engine, "246810", PERM_CM, nullptr, 2000U) == CTAP2_OK);
    auto cmMetaReq = buildCredMgmtReq(CM_CMD_GET_CREDS_METADATA, {}, pin, crypto);
    assert(engine.handleCbor(1, cmMetaReq.data(), cmMetaReq.size(), resp, sizeof(resp), respLen, 2005U));
    assert(resp[0] == CTAP2_OK);
    auto cmRpsLater = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_BEGIN, {}, pin, crypto);
    assert(engine.handleCbor(1, cmRpsLater.data(), cmRpsLater.size(), resp, sizeof(resp), respLen,
                             2000U + PIN_TOKEN_INITIAL_USE_MS + 5000U));
    assert(resp[0] == CTAP2_OK);

    // 18j (T1): MakeCredential denied UP also consumes PERM_MC | PERM_GA
    assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 2500U) == CTAP2_OK);
    auto mcDenyMac = pin.mac(crypto, pin.token, regCdh, 32);
    auto mcDenyReq = buildMakeCredReq("example.com", regCdh, uLife, 4, "deny@example.com", true,
                                      nullptr, 0, &mcDenyMac, 2, 1, -7, false, true);
    prompt.nextResult = UpResult::DENIED;
    assert(engine.handleCbor(1, mcDenyReq.data(), mcDenyReq.size(), resp, sizeof(resp), respLen, 2505U));
    assert(resp[0] == CTAP2_ERR_OPERATION_DENIED);
    prompt.nextResult = UpResult::APPROVED;
    assert(engine.handleCbor(1, mcDenyReq.data(), mcDenyReq.size(), resp, sizeof(resp), respLen, 2510U));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // 18k (T2): silent GA binding to rpA rejects cross-RP MakeCredential to rpB
    assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_GA, nullptr, 2600U) == CTAP2_OK);
    auto gaBindMac = pin.mac(crypto, pin.token, gaCdh, 32);
    auto gaBindA = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                        true, false, &gaBindMac, 2);
    assert(engine.handleCbor(1, gaBindA.data(), gaBindA.size(), resp, sizeof(resp), respLen, 2605U));
    assert(resp[0] == CTAP2_OK);
    auto mcBindMac = pin.mac(crypto, pin.token, regCdh, 32);
    auto mcCrossB = buildMakeCredReq("other.example", regCdh, uLife, 4, "cross@other.example", true,
                                     nullptr, 0, &mcBindMac, 2, 1, -7, false, true);
    assert(engine.handleCbor(1, mcCrossB.data(), mcCrossB.size(), resp, sizeof(resp), respLen, 2610U));
    assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);

    // 18l (T3): 29.999s first-use boundary succeeds
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 3000U) == CTAP2_OK);
    auto edgeMac = pin.mac(crypto, pin.token, gaCdh, 32);
    auto edgeReq = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                        true, false, &edgeMac, 2);
    assert(engine.handleCbor(1, edgeReq.data(), edgeReq.size(), resp, sizeof(resp), respLen,
                             3000U + PIN_TOKEN_INITIAL_USE_MS - 1U));
    assert(resp[0] == CTAP2_OK);

    // 18m (T4): RP-bound token also enforces 30s initial-use deadline
    assert(pin.getToken(crypto, engine, "246810", PERM_GA, "example.com", 4000U) == CTAP2_OK);
    auto boundDeadMac = pin.mac(crypto, pin.token, gaCdh, 32);
    auto boundDeadReq = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                             true, false, &boundDeadMac, 2);
    assert(engine.handleCbor(1, boundDeadReq.data(), boundDeadReq.size(), resp, sizeof(resp), respLen,
                             4000U + PIN_TOKEN_INITIAL_USE_MS));
    assert(resp[0] == CTAP2_ERR_PIN_TOKEN_EXPIRED);

    // 18n (P2-1): cross-cid GetNextAssertion rejected without disturbing owner channel
    auto gaManyCid = buildGetAssertionReq("many.example.com", gaCdh, nullptr, 0, false, true);
    assert(engine.handleCbor(1, gaManyCid.data(), gaManyCid.size(), resp, sizeof(resp), respLen, 5000U));
    assert(resp[0] == CTAP2_OK);
    uint8_t nextCidReq[1] = {CTAP2_CMD_GET_NEXT_ASSERTION};
    assert(engine.handleCbor(2, nextCidReq, 1, resp, sizeof(resp), respLen, 5005U));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
    assert(engine.handleCbor(1, nextCidReq, 1, resp, sizeof(resp), respLen, 5010U));
    assert(resp[0] == CTAP2_OK);

    // 18o (P2-1): cross-cid CM ENUMERATE_RPS_NEXT / ENUMERATE_CREDS_NEXT rejected & CM 30s TTL expiry
    assert(pin.getToken(crypto, engine, "246810", PERM_CM, nullptr, 6000U) == CTAP2_OK);
    auto cmRpsBegCid = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_BEGIN, {}, pin, crypto);
    assert(engine.handleCbor(1, cmRpsBegCid.data(), cmRpsBegCid.size(), resp, sizeof(resp), respLen, 6005U));
    assert(resp[0] == CTAP2_OK);
    auto cmRpsNxtCid = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_NEXT, {}, pin, crypto, false);
    assert(engine.handleCbor(2, cmRpsNxtCid.data(), cmRpsNxtCid.size(), resp, sizeof(resp), respLen, 6010U));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
    assert(engine.handleCbor(1, cmRpsNxtCid.data(), cmRpsNxtCid.size(), resp, sizeof(resp), respLen, 6015U));
    assert(resp[0] == CTAP2_OK);

    auto cmCredsBegCid = buildCredMgmtReq(CM_CMD_ENUMERATE_CREDS_BEGIN,
                                          std::vector<uint8_t>(cmParamBuf, cmParamBuf + cmpw.length()), pin, crypto);
    assert(engine.handleCbor(1, cmCredsBegCid.data(), cmCredsBegCid.size(), resp, sizeof(resp), respLen, 6100U));
    assert(resp[0] == CTAP2_OK);
    auto cmCredsNxtCid = buildCredMgmtReq(CM_CMD_ENUMERATE_CREDS_NEXT, {}, pin, crypto, false);
    assert(engine.handleCbor(2, cmCredsNxtCid.data(), cmCredsNxtCid.size(), resp, sizeof(resp), respLen, 6105U));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
    assert(engine.handleCbor(1, cmCredsNxtCid.data(), cmCredsNxtCid.size(), resp, sizeof(resp), respLen, 6110U));
    assert(resp[0] == CTAP2_OK);
    // Direct expiry path without tick() (run before wraparound call which also expires pinToken_)
    assert(engine.handleCbor(1, cmCredsBegCid.data(), cmCredsBegCid.size(), resp, sizeof(resp), respLen, 6200U));
    assert(resp[0] == CTAP2_OK);
    assert(engine.handleCbor(1, cmCredsNxtCid.data(), cmCredsNxtCid.size(), resp, sizeof(resp), respLen,
                             6200U + CM_ENUM_TTL_MS));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);
    // Proactive tick() + wraparound clears CM cursor even across signed int32 half-range
    assert(engine.handleCbor(1, cmCredsBegCid.data(), cmCredsBegCid.size(), resp, sizeof(resp), respLen, 6300U));
    assert(resp[0] == CTAP2_OK);
    engine.tick(6300U + CM_ENUM_TTL_MS);
    assert(engine.handleCbor(1, cmCredsNxtCid.data(), cmCredsNxtCid.size(), resp, sizeof(resp), respLen,
                             6300U + CM_ENUM_TTL_MS + 0x80000000UL));
    assert(resp[0] == CTAP2_ERR_NOT_ALLOWED);

    // 18p (P3-f): MakeCredential rejects >64B userName / userDisplayName
    {
      char overName[66];
      memset(overName, 'a', 65);
      overName[65] = '\0';
      assert(pin.getToken(crypto, engine, "246810", PERM_MC, nullptr, 7000U) == CTAP2_OK);
      auto overMac = pin.mac(crypto, pin.token, regCdh, 32);
      auto mcOverName = buildMakeCredReq("example.com", regCdh, uLife, 4, overName, true,
                                         nullptr, 0, &overMac, 2, 1, -7, false, true);
      assert(engine.handleCbor(1, mcOverName.data(), mcOverName.size(), resp, sizeof(resp), respLen, 7005U));
      assert(resp[0] == CTAP2_ERR_INVALID_LENGTH);
      // 65B displayName rejected too
      uint8_t db[256];
      CborWriter dw(db, sizeof(db));
      dw.writeMapHeader(6);
      dw.writeUint(1); dw.writeBytes(regCdh, 32);
      dw.writeUint(2); dw.writeMapHeader(1); dw.writeText("id"); dw.writeText("example.com");
      dw.writeUint(3); dw.writeMapHeader(3);
        dw.writeText("id"); dw.writeBytes(uLife, 4);
        dw.writeText("name"); dw.writeText("ok");
        dw.writeText("displayName"); dw.writeText(overName);
      dw.writeUint(4); dw.writeArrayHeader(1); dw.writeMapHeader(2); dw.writeText("alg"); dw.writeInt(-7); dw.writeText("type"); dw.writeText("public-key");
      dw.writeUint(8); dw.writeBytes(overMac.data(), overMac.size());
      dw.writeUint(9); dw.writeUint(2);
      std::vector<uint8_t> mcOverDisp = {CTAP2_CMD_MAKE_CREDENTIAL};
      mcOverDisp.insert(mcOverDisp.end(), db, db + dw.length());
      assert(engine.handleCbor(1, mcOverDisp.data(), mcOverDisp.size(), resp, sizeof(resp), respLen, 7010U));
      assert(resp[0] == CTAP2_ERR_INVALID_LENGTH);
    }

    // 18q (optional #6a): combined PERM_MC | PERM_CM first use via CM extends past 30s & stays unbound
    assert(pin.getToken(crypto, engine, "246810", PERM_MC | PERM_CM, nullptr, 8000U) == CTAP2_OK);
    auto cmMcMeta = buildCredMgmtReq(CM_CMD_GET_CREDS_METADATA, {}, pin, crypto);
    assert(engine.handleCbor(1, cmMcMeta.data(), cmMcMeta.size(), resp, sizeof(resp), respLen, 8005U));
    assert(resp[0] == CTAP2_OK);
    auto cmMcRps = buildCredMgmtReq(CM_CMD_ENUMERATE_RPS_BEGIN, {}, pin, crypto);
    assert(engine.handleCbor(1, cmMcRps.data(), cmMcRps.size(), resp, sizeof(resp), respLen,
                             8000U + PIN_TOKEN_INITIAL_USE_MS + 5000U));
    assert(resp[0] == CTAP2_OK);

    // 18r (optional #6b): bad hmac-secret saltAuth after MAC match still binds RP & marks inUse
    {
      uint8_t badSalt[32] = {0x42};
      HostPinSession hsBad; hsBad.negotiate(crypto, engine, 2);
      assert(pin.getToken(crypto, engine, "246810", PERM_GA, nullptr, 9000U) == CTAP2_OK);
      auto hsGaMac = pin.mac(crypto, pin.token, gaCdh, 32);
      auto badHsGa = buildGetAssertionHmacReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                             hsBad, crypto, badSalt, 32, true, &hsGaMac, 2);
      assert(engine.handleCbor(1, badHsGa.data(), badHsGa.size(), resp, sizeof(resp), respLen, 9005U));
      assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
      auto crossHsGa = buildGetAssertionReq("other.example", gaCdh, nullptr, 0,
                                            true, false, &hsGaMac, 2);
      assert(engine.handleCbor(1, crossHsGa.data(), crossHsGa.size(), resp, sizeof(resp), respLen, 9010U));
      assert(resp[0] == CTAP2_ERR_PIN_AUTH_INVALID);
      auto sameHsGa = buildGetAssertionReq("example.com", gaCdh, rkCred.data(), rkCred.size(),
                                           true, false, &hsGaMac, 2);
      assert(engine.handleCbor(1, sameHsGa.data(), sameHsGa.size(), resp, sizeof(resp), respLen,
                               9000U + PIN_TOKEN_INITIAL_USE_MS + 1000U));
      assert(resp[0] == CTAP2_OK);
    }
  }

  printf("[PASS] Security hardening (!optUp probes, ECDH rotation, user.id match, sticky reset window, lock/perms/proto/excludeList, fail-closed retries, >8 discoverable RKs, multi-match allowList, proactive tick expiry, strict CBOR maps, tail-truncated RP IDs, pinUvAuthToken lifecycle)\n");
}

int main(int argc, char** argv) {
  bool dumpVectors = (argc > 1 && strcmp(argv[1], "--dump-vectors") == 0);
  if (dumpVectors) {
    testCtap2M2AndM3(true);
    testCtap2M4(true);
    return 0;
  }
  testCborCodec();
  testCrypto();
  testCryptoSelfTest();
  testCtap2M2AndM3(false);
  testCtap2M4(false);
  testSecurityHardening();
  printf("ALL FIDO CTAP2 UNIT TESTS PASSED!\n");
  return 0;
}
