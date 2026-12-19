#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <vector>

#include "fido/cbor.h"
#include "fido/ctap2.h"
#include "fido/ctaphid.h"
#include "fido/fido_crypto.h"

using namespace skey::fido;

// 確定性 PRNG（僅供離線單元測試與跨語言向量重現）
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
      cid, req, reqLen, resp, maxResp, outRespLen);
}

static void printHex(const char* label, const uint8_t* data, size_t len) {
  printf("%s=", label);
  for (size_t i = 0; i < len; ++i) printf("%02x", data[i]);
  printf("\n");
}

static std::vector<uint8_t> buildMakeCredReq(const char* rpId,
                                             const uint8_t clientDataHash[32],
                                             const uint8_t userId[8],
                                             const char* userName,
                                             const uint8_t* excludeCredId = nullptr,
                                             size_t excludeLen = 0,
                                             bool reqRk = false,
                                             int64_t alg = -7,
                                             bool includeOptionsUp = false) {
  uint8_t buf[512];
  CborWriter w(buf, sizeof(buf));
  size_t fields = 4;
  if (excludeCredId) fields++;
  if (reqRk || includeOptionsUp) fields++;

  w.writeMapHeader(fields);
  w.writeUint(1); w.writeBytes(clientDataHash, 32);
  w.writeUint(2); w.writeMapHeader(1);
    w.writeText("id"); w.writeText(rpId);
  w.writeUint(3); w.writeMapHeader(2);
    w.writeText("id"); w.writeBytes(userId, 8);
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
  if (reqRk || includeOptionsUp) {
    w.writeUint(7); w.writeMapHeader(1);
    if (reqRk) { w.writeText("rk"); w.writeBool(true); }
    else       { w.writeText("up"); w.writeBool(true); }
  }
  assert(w.ok());
  std::vector<uint8_t> out;
  out.push_back(CTAP2_CMD_MAKE_CREDENTIAL);
  out.insert(out.end(), buf, buf + w.length());
  return out;
}

static std::vector<uint8_t> buildGetAssertionReq(const char* rpId,
                                               const uint8_t clientDataHash[32],
                                               const uint8_t* credId,
                                               size_t credLen,
                                               bool hasOptions = false,
                                               bool optUp = true,
                                               bool optUv = false) {
  uint8_t buf[512];
  CborWriter w(buf, sizeof(buf));
  size_t fields = credId ? 3 : 2;
  if (hasOptions) fields++;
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
    w.writeUint(5); w.writeMapHeader(optUv ? 2 : 1);
    w.writeText("up"); w.writeBool(optUp);
    if (optUv) { w.writeText("uv"); w.writeBool(true); }
  }
  assert(w.ok());
  std::vector<uint8_t> out;
  out.push_back(CTAP2_CMD_GET_ASSERTION);
  out.insert(out.end(), buf, buf + w.length());
  return out;
}

static void extractCredIdFromMakeResp(const uint8_t* resp, size_t respLen,
                                      uint8_t outCredId[STATELESS_CRED_ID_LEN]) {
  assert(respLen > 1 && resp[0] == CTAP2_OK);
  CborReader r(resp + 1, respLen - 1);
  size_t mLen = 0;
  assert(r.readMapHeader(mLen) && mLen == 3);
  bool gotAuth = false;
  for (size_t i = 0; i < mLen; ++i) {
    uint64_t k = 0;
    assert(r.readUint(k));
    if (k == 2) {
      const uint8_t* ad = nullptr;
      size_t adLen = 0;
      assert(r.readBytes(ad, adLen));
      assert(adLen >= 32 + 1 + 4 + 16 + 2 + STATELESS_CRED_ID_LEN);
      assert(ad[32] == 0x41);
      size_t idLen = (static_cast<size_t>(ad[53]) << 8) | ad[54];
      assert(idLen == STATELESS_CRED_ID_LEN);
      memcpy(outCredId, ad + 55, STATELESS_CRED_ID_LEN);
      gotAuth = true;
    } else {
      assert(r.skipValue());
    }
  }
  assert(gotAuth);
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

  // Minimal encoding check: -7 must be single byte 0x26, 2048 must be 0x19 0x08 0x00
  CborReader r(buf, w.length());
  size_t mLen = 0;
  assert(r.readMapHeader(mLen) && mLen == 4);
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
  assert(r.skipValue());
  assert(!r.hasMore());

  // Reject indefinite length (0xBF) & reserved (0x1C) & truncated bstr
  const uint8_t indef[2] = {0xBF, 0xFF};
  size_t tmp = 0;
  assert(!CborReader(indef, sizeof(indef)).readMapHeader(tmp));
  const uint8_t rsv[1] = {0x1C};
  uint64_t utmp = 0;
  assert(!CborReader(rsv, sizeof(rsv)).readUint(utmp));
  const uint8_t trunc[3] = {0x44, 0x01, 0x02};
  assert(!CborReader(trunc, sizeof(trunc)).readBytes(bPtr, bLen));

  // Reject excessive nesting depth (> MAX_DEPTH)
  uint8_t deep[16];
  memset(deep, 0x81, 12); // 12 nested 1-element arrays
  deep[12] = 0x00;
  assert(!CborReader(deep, 13).skipValue());
  printf("[PASS] CBOR canonical encoder & strict decoder\n");
}

static void testCrypto() {
  MbedTlsFidoCrypto crypto(testRandom);
  const uint8_t key[32] = {1, 2, 3, 4};
  const uint8_t iv[12] = {5, 6, 7, 8};
  const uint8_t aad[4] = {'r', 'p', 'i', 'd'};
  const uint8_t pt[16] = "SKeyFidoSecret!";
  uint8_t ct[16] = {0}, dec[16] = {0}, tag[16] = {0};

  assert(crypto.aes256GcmEncrypt(key, iv, aad, 4, pt, 16, ct, tag));
  assert(crypto.aes256GcmDecrypt(key, iv, aad, 4, ct, 16, tag, dec));
  assert(memcmp(pt, dec, 16) == 0);

  // Tampered AAD or tag must fail and zeroize plaintext
  uint8_t badAad[4] = {'x', 'p', 'i', 'd'};
  assert(!crypto.aes256GcmDecrypt(key, iv, badAad, 4, ct, 16, tag, dec));
  tag[0] ^= 0x01;
  assert(!crypto.aes256GcmDecrypt(key, iv, aad, 4, ct, 16, tag, dec));

  // P-256 keypair, pub-from-priv, deterministic ECDSA, and ECDH symmetry
  uint8_t privA[32], xA[32], yA[32];
  uint8_t privB[32], xB[32], yB[32];
  uint8_t xCheck[32], yCheck[32];
  assert(crypto.p256GenerateKeyPair(privA, xA, yA));
  assert(crypto.p256GenerateKeyPair(privB, xB, yB));
  assert(crypto.p256PublicFromPrivate(privA, xCheck, yCheck));
  assert(memcmp(xA, xCheck, 32) == 0 && memcmp(yA, yCheck, 32) == 0);

  uint8_t hash[32] = {0};
  crypto.sha256(pt, sizeof(pt), hash);
  uint8_t sig1[80], sig2[80];
  size_t len1 = 0, len2 = 0;
  assert(crypto.p256EcdsaSignDer(privA, hash, sig1, sizeof(sig1), len1));
  assert(crypto.p256EcdsaSignDer(privA, hash, sig2, sizeof(sig2), len2));
  assert(len1 == len2 && memcmp(sig1, sig2, len1) == 0); // RFC 6979 deterministic

  uint8_t zAB[32], zBA[32];
  assert(crypto.p256EcdhSharedSecret(privA, xB, yB, zAB));
  assert(crypto.p256EcdhSharedSecret(privB, xA, yA, zBA));
  assert(memcmp(zAB, zBA, 32) == 0);
  printf("[PASS] mbedTLS FIDO crypto (AES-GCM, P-256, RFC 6979 ECDSA, ECDH)\n");
}

static void testCtap2Flow(bool dumpVectors) {
  g_rngState = 0xC0FFEE42UL; // 固定種子確保可重現
  MbedTlsFidoCrypto crypto(testRandom);
  MockStore store;
  MockPrompt prompt;
  Ctap2Engine engine(crypto, store, prompt);

  // Check CTAPHID advertises CAPFLAG_CBOR when engine is hooked
  HidMockCtx hctx;
  hctx.engine = &engine;
  CtapHid hid(CtapHidCallbacks{hidSend, nullptr, nullptr, nullptr, hidCbor, &hctx});
  uint8_t initPkt[64] = {0xFF, 0xFF, 0xFF, 0xFF, CMD_INIT | 0x80, 0x00, 0x08,
                         1, 2, 3, 4, 5, 6, 7, 8};
  hid.onPacket(initPkt, 10);
  assert(hctx.tx.size() == 1);
  assert((hctx.tx[0][7 + 16] & CAPFLAG_CBOR) != 0);
  assert((hctx.tx[0][7 + 16] & CAPFLAG_NMSG) != 0);

  uint8_t resp[2048];
  size_t respLen = 0;

  // 1. GetInfo
  uint8_t getInfoReq[1] = {CTAP2_CMD_GET_INFO};
  assert(engine.handleCbor(1, getInfoReq, 1, resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_OK && respLen > 20);
  if (dumpVectors) {
    printHex("GET_INFO_RESP", resp, respLen);
  }

  // 2. Selection
  uint8_t selReq[1] = {CTAP2_CMD_SELECTION};
  assert(engine.handleCbor(1, selReq, 1, resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_OK && prompt.lastOp == UpOp::SELECT);
  prompt.nextResult = UpResult::CANCELLED;
  assert(engine.handleCbor(1, selReq, 1, resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_KEEPALIVE_CANCEL);
  prompt.nextResult = UpResult::APPROVED;

  // 3. MakeCredential (valid ES256)
  const char* rpId = "webauthn.io";
  const uint8_t regCdh[32] = {
      0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
      0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
      0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
      0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F
  };
  const uint8_t userId[8] = {0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4};

  // Error paths first
  auto badAlg = buildMakeCredReq(rpId, regCdh, userId, "alice", nullptr, 0, false, -257);
  assert(engine.handleCbor(1, badAlg.data(), badAlg.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_UNSUPPORTED_ALGORITHM);

  auto badRk = buildMakeCredReq(rpId, regCdh, userId, "alice", nullptr, 0, true);
  assert(engine.handleCbor(1, badRk.data(), badRk.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_UNSUPPORTED_OPTION);

  auto badUp = buildMakeCredReq(rpId, regCdh, userId, "alice", nullptr, 0, false, -7, true);
  assert(engine.handleCbor(1, badUp.data(), badUp.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_INVALID_OPTION);

  // Success path
  auto mcReq = buildMakeCredReq(rpId, regCdh, userId, "alice@example.com");
  assert(engine.handleCbor(1, mcReq.data(), mcReq.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_OK && prompt.lastOp == UpOp::REGISTER);
  assert(strcmp(prompt.lastRp, rpId) == 0);
  assert(strcmp(prompt.lastUser, "alice@example.com") == 0);

  uint8_t credId[STATELESS_CRED_ID_LEN];
  extractCredIdFromMakeResp(resp, respLen, credId);
  if (dumpVectors) {
    printHex("MAKE_CRED_RP", reinterpret_cast<const uint8_t*>(rpId), strlen(rpId));
    printHex("MAKE_CRED_CDH", regCdh, sizeof(regCdh));
    printHex("MAKE_CRED_RESP", resp, respLen);
  }

  // excludeList must prompt UP first, then return CREDENTIAL_EXCLUDED
  int prevCalls = prompt.callCount;
  auto exclReq = buildMakeCredReq(rpId, regCdh, userId, "alice", credId, sizeof(credId));
  assert(engine.handleCbor(1, exclReq.data(), exclReq.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_CREDENTIAL_EXCLUDED);
  assert(prompt.callCount == prevCalls + 1);

  // 4. GetAssertion (valid)
  const uint8_t gaCdh[32] = {
      0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
      0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
      0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
      0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF
  };
  auto gaReq = buildGetAssertionReq(rpId, gaCdh, credId, sizeof(credId));
  assert(engine.handleCbor(1, gaReq.data(), gaReq.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_OK && store.counter == 1 && prompt.lastOp == UpOp::SIGN_IN);
  if (dumpVectors) {
    printHex("GET_ASSERT_CDH", gaCdh, sizeof(gaCdh));
    printHex("GET_ASSERT_RESP", resp, respLen);
  }

  // up=false silent probe must NOT prompt UP or increment signCount
  prevCalls = prompt.callCount;
  auto gaSilent = buildGetAssertionReq(rpId, gaCdh, credId, sizeof(credId), true, false);
  assert(engine.handleCbor(1, gaSilent.data(), gaSilent.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_OK && store.counter == 1 && prompt.callCount == prevCalls);

  // Cross-RP replay must fail (AAD mismatch)
  auto gaWrongRp = buildGetAssertionReq("evil.example", gaCdh, credId, sizeof(credId));
  assert(engine.handleCbor(1, gaWrongRp.data(), gaWrongRp.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // Tampered credId must fail
  uint8_t badCred[STATELESS_CRED_ID_LEN];
  memcpy(badCred, credId, sizeof(badCred));
  badCred[20] ^= 0x55;
  auto gaBadCred = buildGetAssertionReq(rpId, gaCdh, badCred, sizeof(badCred));
  assert(engine.handleCbor(1, gaBadCred.data(), gaBadCred.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // Empty allowList (no RK in M2)
  auto gaEmpty = buildGetAssertionReq(rpId, gaCdh, nullptr, 0);
  assert(engine.handleCbor(1, gaEmpty.data(), gaEmpty.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_NO_CREDENTIALS);

  // User denial
  prompt.nextResult = UpResult::DENIED;
  assert(engine.handleCbor(1, gaReq.data(), gaReq.size(), resp, sizeof(resp), respLen));
  assert(resp[0] == CTAP2_ERR_OPERATION_DENIED && store.counter == 1);

  if (!dumpVectors) {
    printf("[PASS] CTAP2.1 engine (GetInfo, Selection, MakeCredential, GetAssertion, Stateless AAD)\n");
  }
}

int main(int argc, char** argv) {
  bool dumpVectors = (argc > 1 && strcmp(argv[1], "--dump-vectors") == 0);
  if (dumpVectors) {
    testCtap2Flow(true);
    return 0;
  }
  testCborCodec();
  testCrypto();
  testCtap2Flow(false);
  printf("ALL FIDO CTAP2 UNIT TESTS PASSED!\n");
  return 0;
}
