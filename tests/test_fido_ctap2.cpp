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
    retries = r;
    return true;
  }

  size_t residentKeyCount() const override { return rks.size(); }
  size_t maxResidentKeys() const override { return 8; }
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
                   const char* pin, uint8_t perms = 0, const char* rpId = nullptr,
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
                                             bool includeOptionsUp = false) {
  uint8_t buf[640];
  CborWriter w(buf, sizeof(buf));
  size_t fields = 4;
  if (excludeCredId) fields++;
  if (credProtect > 0) fields++;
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
  if (credProtect > 0) {
    w.writeUint(6); w.writeMapHeader(1);
    w.writeText("credProtect"); w.writeUint(credProtect);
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

  // Change PIN with wrong old PIN -> decrements retries
  assert(host2.changePin(crypto, engine, "000000", "654321") == CTAP2_ERR_PIN_INVALID);
  assert(store.retries == 7);
  // 2nd wrong -> 6 retries, 3rd wrong -> PIN_AUTH_BLOCKED
  assert(host2.changePin(crypto, engine, "000000", "654321") == CTAP2_ERR_PIN_INVALID);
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
  extractCredIdFromMakeResp(resp, respLen, 0x45); // UP|UV|AT

  // Duplicate (rpIdHash, userId1) overwrites existing RK (still count == 1, replaces keypair)
  assert(engine.handleCbor(1, rk1Req.data(), rk1Req.size(), resp, sizeof(resp), respLen, 1210));
  assert(resp[0] == CTAP2_OK && store.rks.size() == 1);
  if (dumpVectors) printHex("RK_MAKE_CRED_RESP", resp, respLen);

  // Add 2nd user for same RP
  auto rk2Req = buildMakeCredReq(rpId, regCdh, userId2, 8, "bob@webauthn.io", true,
                                 nullptr, 0, &mcPinParam, 2, 2);
  assert(engine.handleCbor(1, rk2Req.data(), rk2Req.size(), resp, sizeof(resp), respLen, 1220));
  assert(resp[0] == CTAP2_OK && store.rks.size() == 2);

  // Empty allowList WITHOUT PIN fails credProtect=2 filter
  auto gaRkNoPin = buildGetAssertionReq(rpId, gaCdh, nullptr, 0);
  assert(engine.handleCbor(1, gaRkNoPin.data(), gaRkNoPin.size(), resp, sizeof(resp), respLen, 1230));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // Wrong RP token rejected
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

  // 5. Exportable Seed policy forces signCount = 0
  store.policy = BackupPolicy::EXPORTABLE_SEED;
  auto gaExp = buildGetAssertionReq(rpId, gaCdh, nullptr, 0, false, true, &gaPinParam, 2);
  assert(engine.handleCbor(1, gaExp.data(), gaExp.size(), resp, sizeof(resp), respLen, 1280));
  assert(resp[0] == CTAP2_OK && store.counter == 2); // counter NOT incremented

  // 6. authenticatorReset (10s window)
  uint8_t resetReq[1] = {CTAP2_CMD_RESET};
  assert(engine.handleCbor(1, resetReq, 1, resp, sizeof(resp), respLen, 15000));
  assert(resp[0] == CTAP2_ERR_NOT_ALLOWED); // after 10s boot window
  assert(engine.handleCbor(1, resetReq, 1, resp, sizeof(resp), respLen, 5000));
  assert(resp[0] == CTAP2_OK && !store.hasPin() && store.rks.empty());

  if (!dumpVectors) {
    printf("[PASS] CTAP2.1 M3 (ClientPIN v1/v2, RK overwrite, credProtect, GetNextAssertion, Export policy, Reset)\n");
  }
}

int main(int argc, char** argv) {
  bool dumpVectors = (argc > 1 && strcmp(argv[1], "--dump-vectors") == 0);
  if (dumpVectors) {
    testCtap2M2AndM3(true);
    return 0;
  }
  testCborCodec();
  testCrypto();
  testCtap2M2AndM3(false);
  printf("ALL FIDO CTAP2 UNIT TESTS PASSED!\n");
  return 0;
}
