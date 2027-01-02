// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

#include "skey_core.h"

namespace {

uint32_t g_testRngState = 0x12345678U;
uint32_t testRng() {
  g_testRngState = g_testRngState * 1664525U + 1013904223U;
  return g_testRngState;
}

void fillTestRandom(uint8_t* buf, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    buf[i] = static_cast<uint8_t>(testRng() >> 24);
  }
}

std::string encryptV1(const std::string& pt, const uint8_t key[32], const uint8_t iv[16]) {
  size_t pLen = pt.size();
  assert(pLen <= 65536U);
  size_t pad = 16U - (pLen % 16U);
  size_t cLen = pLen + pad;
  std::vector<uint8_t> inB(cLen, static_cast<uint8_t>(pad));
  memcpy(inB.data(), pt.data(), pLen);

  std::vector<uint8_t> combined(16U + cLen, 0);
  memcpy(combined.data(), iv, 16);
  uint8_t ivCopy[16];
  memcpy(ivCopy, iv, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  assert(mbedtls_aes_setkey_enc(&aes, key, 256) == 0);
  assert(mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, cLen, ivCopy,
                               inB.data(), combined.data() + 16) == 0);
  mbedtls_aes_free(&aes);

  return skey::base64EncodeBytes(combined.data(), combined.size());
}

std::string encryptV0(const std::string& pt) {
  size_t pLen = pt.size();
  size_t pad = 16U - (pLen % 16U);
  size_t cLen = pLen + pad;
  std::vector<uint8_t> inB(cLen, static_cast<uint8_t>(pad));
  memcpy(inB.data(), pt.data(), pLen);

  std::vector<uint8_t> cipher(cLen, 0);
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  assert(mbedtls_aes_setkey_enc(&aes, skey::LEGACY_V0_KEY, 256) == 0);
  for (size_t off = 0; off < cLen; off += 16U) {
    assert(mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT,
                                 inB.data() + off, cipher.data() + off) == 0);
  }
  mbedtls_aes_free(&aes);
  return skey::base64EncodeBytes(cipher.data(), cipher.size());
}

void testTotpRfc6238Vectors() {
  // Secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  const std::string b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  struct Vec {
    uint64_t epoch;
    const char* code6;
  } vecs[] = {
    {59ULL,          "287082"},
    {1111111109ULL,  "081804"},
    {1111111111ULL,  "050471"},
    {1234567890ULL,  "005924"},
    {2000000000ULL,  "279037"},
    {20000000000ULL, "353130"},
  };
  for (const auto& v : vecs) {
    char out[7] = {0};
    assert(skey::generateTotpCode(b32, v.epoch, out));
    assert(strcmp(out, v.code6) == 0);
  }
  // Spaced, lowercase, hyphenated secret produces the exact same code
  char outFmt[7] = {0};
  assert(skey::generateTotpCode(" gezd-gnbv gy3t qojq-gezd gnbv gy3t qojq ", 1234567890ULL, outFmt));
  assert(strcmp(outFmt, "005924") == 0);
  printf("[PASS] RFC 6238 SHA-1 TOTP vectors\n");
}

void testBase32ValidationAndDecoding() {
  assert(skey::isValidTotpSecretStr(""));
  assert(skey::isValidTotpSecretStr("   \t\n "));
  assert(!skey::isValidTotpSecretStr("===="));
  assert(!skey::isValidTotpSecretStr("---"));
  assert(!skey::isValidTotpSecretStr("A"));
  assert(!skey::isValidTotpSecretStr("AAA"));
  assert(!skey::isValidTotpSecretStr("AAAAAA"));
  assert(!skey::isValidTotpSecretStr("JBSW=Y3DP"));
  assert(!skey::isValidTotpSecretStr("JBSW0189"));
  assert(!skey::isValidTotpSecretStr("JBSWY=="));    // wrong pad count (5 data + 2 pad)
  assert(!skey::isValidTotpSecretStr("JBSWY3=="));   // impossible 6 data chars
  assert(!skey::isValidTotpSecretStr("JBSWY3DP="));  // 8 data chars cannot have padding

  assert(skey::isValidTotpSecretStr("JBSWY3D="));     // valid 4-byte Base32 (7 data + 1 pad)
  assert(skey::isValidTotpSecretStr("JBSWY3DPEHPK3PXP"));
  assert(skey::isValidTotpSecretStr("jbsw-y3dp ehpk 3pxp"));
  assert(skey::isValidTotpSecretStr("MZXW6==="));     // "foo"

  // 160-char Base32 = 100 decoded bytes -> valid (<= 128 bytes & <= 208 chars)
  std::string sec160(160, 'A');
  assert(skey::isValidTotpSecretStr(sec160));
  uint8_t dec[skey::MAX_TOTP_SECRET_BYTES];
  assert(skey::base32Decode(sec160, dec, sizeof(dec)) == 100);
  // Reject truncation when maxLen is smaller than decoded output
  assert(skey::base32Decode(sec160, dec, 64) == -1);

  // Full 128 decoded bytes: 205 data chars (unpadded) and 208 chars with "===" padding -> valid
  std::string sec205(205, 'A');
  std::string sec208Padded = sec205 + "===";
  assert(skey::isValidTotpSecretStr(sec205));
  assert(skey::base32Decode(sec205, dec, sizeof(dec)) == 128);
  assert(skey::isValidTotpSecretStr(sec208Padded));
  assert(skey::base32Decode(sec208Padded, dec, sizeof(dec)) == 128);

  // 207 / 208 data chars decode to 129 / 130 bytes -> rejected by 128-byte cap
  assert(!skey::isValidTotpSecretStr(std::string(207, 'A')));
  assert(!skey::isValidTotpSecretStr(std::string(208, 'A')));

  // > 208 input chars -> rejected
  assert(!skey::isValidTotpSecretStr(std::string(216, 'A')));

  // Invisible UTF-8 whitespace (NBSP, fullwidth space, ZWSP/ZWNJ/ZWJ, Word Joiner, BOM)
  const std::string utf8SpacedSecret =
      "\xEF\xBB\xBF\xC2\xA0JBSW\xE2\x80\x8BY3DP\xE2\x80\x8C"
      "EHPK\xE2\x80\x8D\xE2\x81\xA0\xE3\x80\x80" "3PXP\xC2\xA0";
  assert(skey::isValidTotpSecretStr(utf8SpacedSecret));
  assert(skey::normalizeTotpSecretStr(utf8SpacedSecret) == "JBSWY3DPEHPK3PXP");
  char cleanCode[7] = {0};
  char spacedCode[7] = {0};
  assert(skey::generateTotpCode("JBSWY3DPEHPK3PXP", 1234567890ULL, cleanCode));
  assert(skey::generateTotpCode(utf8SpacedSecret, 1234567890ULL, spacedCode));
  assert(strcmp(cleanCode, spacedCode) == 0);

  // Unicode-whitespace-only input behaves like blank input for /edit preservation,
  // but fails generateTotpCode; hyphen-only and non-whitespace/truncated UTF-8 are rejected.
  const std::string unicodeSpaceOnly = "\xC2\xA0\xE2\x80\x8B\xE3\x80\x80\xEF\xBB\xBF";
  assert(skey::isValidTotpSecretStr(unicodeSpaceOnly));
  assert(skey::normalizeTotpSecretStr(unicodeSpaceOnly).empty());
  char emptyOut[7] = {0};
  assert(!skey::generateTotpCode(unicodeSpaceOnly, 1234567890ULL, emptyOut));
  assert(!skey::isValidTotpSecretStr("\xC2\xA0---\xE3\x80\x80"));
  assert(!skey::isValidTotpSecretStr("\xC2\xA1JBSWY3DPEHPK3PXP"));
  assert(!skey::isValidTotpSecretStr("\xC2"));
  assert(!skey::isValidTotpSecretStr("\xE2\x80"));
  printf("[PASS] Base32 validation & strict decode\n");
}

void testDs3231Parser() {
  uint32_t epoch = 0;

  // 2024-02-29 23:59:59 UTC (24h leap day)
  const uint8_t leapRegs[7] = {0x59, 0x59, 0x23, 0x04, 0x29, 0x02, 0x24};
  assert(skey::parseDs3231Registers(leapRegs, epoch));
  assert(epoch == 1709251199U);

  // 2025-02-29 invalid (non-leap year)
  const uint8_t nonLeapRegs[7] = {0x00, 0x00, 0x12, 0x06, 0x29, 0x02, 0x25};
  assert(!skey::parseDs3231Registers(nonLeapRegs, epoch));

  // 2000-02-29 valid (divisible by 400)
  const uint8_t y2kLeap[7] = {0x00, 0x00, 0x00, 0x02, 0x29, 0x02, 0x00};
  assert(skey::parseDs3231Registers(y2kLeap, epoch));
  assert(epoch == 951782400U);

  // 12-hour mode tests:
  // 12:00:00 AM (bit6=1, bit5=0, h=12 -> 0x40|0x12 = 0x52) -> 00:00:00
  const uint8_t am12[7] = {0x00, 0x00, 0x52, 0x01, 0x01, 0x01, 0x26};
  assert(skey::parseDs3231Registers(am12, epoch));
  assert(epoch == 1767225600U); // 2026-01-01 00:00:00 UTC

  // 12:30:00 PM (bit6=1, bit5=1, h=12 -> 0x60|0x12 = 0x72) -> 12:30:00
  const uint8_t pm12[7] = {0x00, 0x30, 0x72, 0x01, 0x01, 0x01, 0x26};
  assert(skey::parseDs3231Registers(pm12, epoch));
  assert(epoch == 1767225600U + 12U * 3600U + 30U * 60U);

  // 11:59:59 PM (bit6=1, bit5=1, h=11 -> 0x60|0x11 = 0x71) -> 23:59:59
  const uint8_t pm11[7] = {0x59, 0x59, 0x71, 0x01, 0x01, 0x01, 0x26};
  assert(skey::parseDs3231Registers(pm11, epoch));
  assert(epoch == 1767225600U + 23U * 3600U + 59U * 60U + 59U);

  // Invalid 12-hour value: 00 AM or 13 PM
  const uint8_t bad12a[7] = {0x00, 0x00, 0x40, 0x01, 0x01, 0x01, 0x26};
  const uint8_t bad12b[7] = {0x00, 0x00, 0x73, 0x01, 0x01, 0x01, 0x26};
  assert(!skey::parseDs3231Registers(bad12a, epoch));
  assert(!skey::parseDs3231Registers(bad12b, epoch));

  // Invalid BCD / I2C floating 0xFF / reserved bit set
  const uint8_t allFf[7] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  const uint8_t badBcd[7] = {0x1A, 0x00, 0x12, 0x01, 0x01, 0x01, 0x26};
  const uint8_t badRes[7] = {0x80, 0x00, 0x12, 0x01, 0x01, 0x01, 0x26};
  assert(!skey::parseDs3231Registers(allFf, epoch));
  assert(!skey::parseDs3231Registers(badBcd, epoch));
  assert(!skey::parseDs3231Registers(badRes, epoch));

  printf("[PASS] DS3231 register parser\n");
}

void testVaultCryptoAndMigration() {
  uint8_t master[32];
  uint8_t aesKey[32];
  uint8_t hmacKey[32];
  fillTestRandom(master, sizeof(master));
  assert(skey::hkdfSha256(master, 32, reinterpret_cast<const uint8_t*>("AES"), 3, aesKey, 32));
  assert(skey::hkdfSha256(master, 32, reinterpret_cast<const uint8_t*>("HMAC"), 4, hmacKey, 32));

  // v3 roundtrip & tamper detection
  std::string encV3;
  assert(skey::encryptAuthenticated("Sup3rS3cret!中文密碼", aesKey, hmacKey, 0x03, fillTestRandom, encV3));
  std::string dec;
  bool mig = true;
  assert(skey::decryptVaultFieldCore(encV3, aesKey, hmacKey, master, false, dec, &mig));
  assert(dec == "Sup3rS3cret!中文密碼");
  assert(!mig);

  // Tamper version, IV, ciphertext, HMAC bytes
  std::vector<uint8_t> raw;
  assert(skey::base64DecodeBytes(encV3, raw));
  for (size_t idx : {size_t(0), size_t(1), size_t(17), raw.size() - 1}) {
    std::vector<uint8_t> tampered = raw;
    tampered[idx] ^= 0x01;
    std::string b64 = skey::base64EncodeBytes(tampered.data(), tampered.size());
    assert(!skey::decryptVaultFieldCore(b64, aesKey, hmacKey, master, false, dec, &mig));
  }

  // Empty field stays empty with no migration
  assert(skey::decryptVaultFieldCore("", aesKey, hmacKey, master, false, dec, &mig));
  assert(dec.empty() && !mig);

  // Migration from v0 ECB (must work when allowed, fail when strict v3-only)
  std::string v0 = encryptV0("AlphaPassword_0");
  assert(!skey::decryptVaultFieldCore(v0, aesKey, hmacKey, master, false, dec, &mig));
  assert(skey::decryptVaultFieldCore(v0, aesKey, hmacKey, master, true, dec, &mig));
  assert(dec == "AlphaPassword_0" && mig);

  // Migration from v1 CBC with IV explicitly starting with 0x02 and 0x03!
  for (uint8_t firstIv : {uint8_t(0x02), uint8_t(0x03), uint8_t(0xAA)}) {
    uint8_t iv[16];
    fillTestRandom(iv, sizeof(iv));
    iv[0] = firstIv;
    std::string v1 = encryptV1("LegacyV1Pass!42", master, iv);
    assert(!skey::decryptVaultFieldCore(v1, aesKey, hmacKey, master, false, dec, &mig));
    assert(skey::decryptVaultFieldCore(v1, aesKey, hmacKey, master, true, dec, &mig));
    assert(dec == "LegacyV1Pass!42" && mig);
  }

  // Migration from v2 (deviceMasterKey) & v2 (aesKey from b843e16)
  std::string v2Master;
  assert(skey::encryptAuthenticated("V2MasterKeyPass", master, hmacKey, 0x02, fillTestRandom, v2Master));
  assert(!skey::decryptVaultFieldCore(v2Master, aesKey, hmacKey, master, false, dec, &mig));
  assert(skey::decryptVaultFieldCore(v2Master, aesKey, hmacKey, master, true, dec, &mig));
  assert(dec == "V2MasterKeyPass" && mig);

  std::string v2Aes;
  assert(skey::encryptAuthenticated("V2AesKeyPass_b843e16", aesKey, hmacKey, 0x02, fillTestRandom, v2Aes));
  assert(!skey::decryptVaultFieldCore(v2Aes, aesKey, hmacKey, master, false, dec, &mig));
  assert(skey::decryptVaultFieldCore(v2Aes, aesKey, hmacKey, master, true, dec, &mig));
  assert(dec == "V2AesKeyPass_b843e16" && mig);

  // Stress test 500 random v1 ciphertexts and 500 random v2(master) ciphertexts
  for (int i = 0; i < 500; ++i) {
    std::string pt = "Account_" + std::to_string(i) + "_Secr3t!";
    uint8_t iv[16];
    fillTestRandom(iv, sizeof(iv));
    std::string c1 = encryptV1(pt, master, iv);
    assert(skey::decryptVaultFieldCore(c1, aesKey, hmacKey, master, true, dec, &mig));
    assert(dec == pt && mig);

    std::string c2;
    assert(skey::encryptAuthenticated(pt, master, hmacKey, 0x02, fillTestRandom, c2));
    assert(skey::decryptVaultFieldCore(c2, aesKey, hmacKey, master, true, dec, &mig));
    assert(dec == pt && mig);
  }

  printf("[PASS] Vault v3 crypto & lossless migration (1000+ stress cases)\n");
}

void testLockoutParsingCookieEscape() {
  assert(skey::getLockMs(0) == 0UL);
  assert(skey::getLockMs(4) == 0UL);
  assert(skey::getLockMs(5) == 60000UL);
  assert(skey::getLockMs(9) == 60000UL);
  assert(skey::getLockMs(10) == 600000UL);
  assert(skey::getLockMs(14) == 600000UL);
  assert(skey::getLockMs(15) == 3600000UL);
  assert(skey::getLockMs(19) == 3600000UL);
  assert(skey::getLockMs(20) == 86400000UL);

  // 32-bit millis() wraparound
  assert(skey::isTimeActive(0x00000010U, 0xFFFFFFF0U));
  assert(!skey::isTimeActive(0xFFFFFFF0U, 0x00000010U));
  assert(!skey::isTimeActive(0U, 100U));

  // RTC jumped backward 26 years -> clamped to failCount max tier (60s for 5 fails)
  assert(skey::clampRemainingLockSec(1767225600U, 946684800U, 5) == 60U);
  assert(skey::clampRemainingLockSec(1767225660U, 1767225610U, 5) == 50U);
  assert(skey::clampRemainingLockSec(1767225600U, 1767225600U, 5) == 0U);
  // RTC failure on boot (nowEpoch == 0): fail-closed when endEpoch > 0, 0 when endEpoch == 0
  assert(skey::clampRemainingLockSec(1767225600U, 0U, 5) == 60U);
  assert(skey::clampRemainingLockSec(1767225600U, 0U, 10) == 600U);
  assert(skey::clampRemainingLockSec(0U, 0U, 5) == 0U);
  // Sentinel when RTC was unavailable at lock time or clock wrapped
  assert(skey::computeLockEndEpoch(0U, 60U) == skey::LOCK_EPOCH_UNAVAILABLE);
  assert(skey::computeLockEndEpoch(1767225600U, 60U) == 1767225660U);
  assert(skey::computeLockEndEpoch(1767225600U, 0U) == 0U);
  assert(skey::computeLockEndEpoch(0xFFFFFFF0U, 60U) == skey::LOCK_EPOCH_UNAVAILABLE);
  assert(skey::clampRemainingLockSec(skey::LOCK_EPOCH_UNAVAILABLE, 0U, 5) == 60U);
  assert(skey::clampRemainingLockSec(skey::LOCK_EPOCH_UNAVAILABLE, 1767225600U, 10) == 600U);
  assert(skey::clampRemainingLockSec(skey::LOCK_EPOCH_UNAVAILABLE, 0xFFFFFFFFU, 15) == 3600U);
  assert(skey::clampRemainingLockSec(skey::LOCK_EPOCH_UNAVAILABLE, 1767225600U, 20) == 86400U);

  // Printable ASCII validation (HID safety)
  assert(skey::isPrintableAscii(""));
  std::string allPrintable;
  for (uint8_t ch = 0x20U; ch <= 0x7EU; ++ch) {
    allPrintable.push_back(static_cast<char>(ch));
  }
  assert(skey::isPrintableAscii(allPrintable));
  assert(!skey::isPrintableAscii("abc\rdef"));
  assert(!skey::isPrintableAscii("abc\ndef"));
  assert(!skey::isPrintableAscii("abc\tdef"));
  assert(!skey::isPrintableAscii(std::string("abc") + static_cast<char>(0x1F)));
  assert(!skey::isPrintableAscii(std::string("abc") + static_cast<char>(0x7F)));
  assert(!skey::isPrintableAscii("密碼"));
  assert(!skey::isPrintableAscii("caf\xC3\xA9"));

  // UTF-8 label validation (codepoints & maxBytes)
  assert(!skey::validateLabelUtf8("", 32, 96));
  assert(!skey::validateLabelUtf8("Git\nHub", 32, 96));
  assert(!skey::validateLabelUtf8(std::string("A") + static_cast<char>(0x01), 32, 96));
  assert(!skey::validateLabelUtf8(std::string("A") + static_cast<char>(0x7F), 32, 96));
  assert(!skey::validateLabelUtf8("\xFF", 32, 96));
  assert(!skey::validateLabelUtf8("\xC0\xAF", 32, 96));          // overlong UTF-8
  assert(!skey::validateLabelUtf8("\xED\xA0\x80", 32, 96));      // surrogate U+D800
  assert(skey::validateLabelUtf8(std::string(32, 'A'), 32, 96));
  assert(!skey::validateLabelUtf8(std::string(33, 'A'), 32, 96));
  std::string cjk32;
  for (int i = 0; i < 32; ++i) cjk32 += "密"; // 3 bytes each -> 96 bytes
  assert(skey::validateLabelUtf8(cjk32, 32, 96));
  assert(!skey::validateLabelUtf8(cjk32 + "碼", 32, 96));
  std::string emoji24;
  for (int i = 0; i < 24; ++i) emoji24 += "\xF0\x9F\x94\x90"; // 4 bytes each -> 96 bytes
  assert(skey::validateLabelUtf8(emoji24, 32, 96));
  assert(!skey::validateLabelUtf8(emoji24 + "\xF0\x9F\x94\x90", 32, 96)); // 100 bytes > 96

  // Cookie parsing
  std::string cv;
  assert(!skey::extractCookieValue("fakesk=tok123", "sk", cv));
  assert(skey::extractCookieValue("a=1; sk=tok123; b=2", "sk", cv) && cv == "tok123");
  assert(skey::extractCookieValue("sk=tok123_extra", "sk", cv) &&
         !skey::ctEqualBytes(cv.data(), cv.size(), "tok123", 6));

  // Strict int/uint32 parsing
  long iv = 0;
  assert(skey::parseStrictInt("0", iv, 0, 10) && iv == 0);
  assert(skey::parseStrictInt("-720", iv, -720, 840) && iv == -720);
  assert(!skey::parseStrictInt("", iv, 0, 10));
  assert(!skey::parseStrictInt("0abc", iv, 0, 10));
  assert(!skey::parseStrictInt(" 0", iv, 0, 10));
  assert(!skey::parseStrictInt("11", iv, 0, 10));
  assert(!skey::parseStrictInt("99999999999999999999999", iv, -10, 10));

  uint32_t uv = 0;
  assert(skey::parseStrictUint32("1767225600", uv, 1600000001UL, 4102444799UL) &&
         uv == 1767225600U);
  assert(!skey::parseStrictUint32("-1", uv, 0, 100));
  assert(!skey::parseStrictUint32("1600000000", uv, 1600000001UL, 4102444799UL));

  // HTML escaping
  assert(skey::escapeHtmlStr("a&b<c>d\"e'f") == "a&amp;b&lt;c&gt;d&quot;e&#39;f");

  // Unbiased RNG range
  for (uint32_t bound : {1U, 2U, 6U, 36U, 52U}) {
    for (int i = 0; i < 200; ++i) {
      uint32_t idx = skey::randomIndex(bound, testRng);
      assert(idx < bound);
    }
  }

  {
    std::string secretBuf = "SensitivePlaintext1234567890!";
    {
      skey::ScopedStdStringWipe wipe{secretBuf};
    }
    for (char c : secretBuf) assert(c == '\0');
  }

  // Verified US-QWERTY ASCII-to-HID mapping
  for (uint16_t b = 0x20U; b <= 0x7EU; ++b) {
    skey::HidKeyStroke st = {0xFFU, 0xFFU};
    assert(skey::asciiToHidKey(static_cast<char>(b), st));
    assert(st.keycode != 0U);
    assert(st.modifiers == 0x00U || st.modifiers == 0x02U);
  }
  for (uint16_t b = 0x00U; b <= 0xFFU; ++b) {
    if (b >= 0x20U && b <= 0x7EU) continue;
    skey::HidKeyStroke st = {0xAAU, 0x55U};
    assert(!skey::asciiToHidKey(static_cast<char>(b), st));
    assert(st.modifiers == 0U && st.keycode == 0U);
  }
  auto checkHid = [](char ch, uint8_t expMod, uint8_t expKey) {
    skey::HidKeyStroke st = {0, 0};
    assert(skey::asciiToHidKey(ch, st));
    assert(st.modifiers == expMod && st.keycode == expKey);
  };
  checkHid(' ',  0x00U, 0x2CU);
  checkHid('0',  0x00U, 0x27U);
  for (char d = '1'; d <= '9'; ++d) {
    checkHid(d, 0x00U, static_cast<uint8_t>(0x1EU + (d - '1')));
  }
  for (char ch = 'a'; ch <= 'z'; ++ch) {
    checkHid(ch, 0x00U, static_cast<uint8_t>(0x04U + (ch - 'a')));
  }
  for (char ch = 'A'; ch <= 'Z'; ++ch) {
    checkHid(ch, 0x02U, static_cast<uint8_t>(0x04U + (ch - 'A')));
  }
  const struct { char ch; uint8_t mod; uint8_t key; } punct[] = {
    {'!', 0x02U, 0x1EU}, {'"', 0x02U, 0x34U}, {'#', 0x02U, 0x20U}, {'$', 0x02U, 0x21U},
    {'%', 0x02U, 0x22U}, {'&', 0x02U, 0x24U}, {'\'', 0x00U, 0x34U}, {'(', 0x02U, 0x26U},
    {')', 0x02U, 0x27U}, {'*', 0x02U, 0x25U}, {'+', 0x02U, 0x2EU}, {',', 0x00U, 0x36U},
    {'-', 0x00U, 0x2DU}, {'.', 0x00U, 0x37U}, {'/', 0x00U, 0x38U}, {':', 0x02U, 0x33U},
    {';', 0x00U, 0x33U}, {'<', 0x02U, 0x36U}, {'=', 0x00U, 0x2EU}, {'>', 0x02U, 0x37U},
    {'?', 0x02U, 0x38U}, {'@', 0x02U, 0x1FU}, {'[', 0x00U, 0x2FU}, {'\\', 0x00U, 0x31U},
    {']', 0x00U, 0x30U}, {'^', 0x02U, 0x23U}, {'_', 0x02U, 0x2DU}, {'`', 0x00U, 0x35U},
    {'{', 0x02U, 0x2FU}, {'|', 0x02U, 0x31U}, {'}', 0x02U, 0x30U}, {'~', 0x02U, 0x35U},
  };
  for (const auto& p : punct) checkHid(p.ch, p.mod, p.key);

  // CapsLock LED compensation: flip Shift only for ASCII letters, keep digits & symbols unchanged
  for (uint16_t b = 0x20U; b <= 0x7EU; ++b) {
    char ch = static_cast<char>(b);
    skey::HidKeyStroke normal = {0, 0};
    skey::HidKeyStroke caps = {0, 0};
    assert(skey::asciiToHidKey(ch, normal, false));
    assert(skey::asciiToHidKey(ch, caps, true));
    assert(caps.keycode == normal.keycode);
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
      assert(caps.modifiers == (normal.modifiers ^ 0x02U));
    } else {
      assert(caps.modifiers == normal.modifiers);
    }
  }

  // HID Keypad 0-9 mapping (used to bypass IME for TOTP when NumLock is active)
  skey::HidKeyStroke kp = {0xFFU, 0xFFU};
  assert(skey::digitToHidKeypadKey('0', kp) && kp.modifiers == 0x00U && kp.keycode == 0x62U);
  for (char d = '1'; d <= '9'; ++d) {
    assert(skey::digitToHidKeypadKey(d, kp));
    assert(kp.modifiers == 0x00U && kp.keycode == static_cast<uint8_t>(0x59U + (d - '1')));
  }
  for (char bad : {'a', '/', ':', '-', ' ', '\0'}) {
    kp = {0xAAU, 0x55U};
    assert(!skey::digitToHidKeypadKey(bad, kp));
    assert(kp.modifiers == 0x00U && kp.keycode == 0x00U);
  }

  printf("[PASS] Lockout, wraparound, cookies, strict parsing, HTML escape & RNG\n");
}

} // namespace

int main(int argc, char** argv) {
  if (argc >= 2 && strcmp(argv[1], "--totp") == 0 && argc == 4) {
    char code[7] = {0};
    uint64_t epoch = strtoull(argv[3], nullptr, 10);
    if (!skey::generateTotpCode(argv[2], epoch, code)) return 1;
    printf("%s\n", code);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "--pbkdf2") == 0 && argc == 5) {
    uint32_t iters = (uint32_t)strtoul(argv[4], nullptr, 10);
    uint8_t dk[32] = {0};
    if (!skey::pbkdf2HmacSha256(
            reinterpret_cast<const uint8_t*>(argv[2]), strlen(argv[2]),
            reinterpret_cast<const uint8_t*>(argv[3]), strlen(argv[3]),
            iters, dk, sizeof(dk))) {
      return 1;
    }
    printf("%s\n", skey::bytesToHex(dk, sizeof(dk)).c_str());
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "--hkdf") == 0 && argc == 4) {
    // argv[2] = 64-hex ikm, argv[3] = info string
    std::string hex = argv[2];
    if (hex.size() != 64) return 1;
    uint8_t ikm[32];
    for (size_t i = 0; i < 32; ++i) {
      unsigned int v = 0;
      if (sscanf(hex.c_str() + i * 2, "%2x", &v) != 1) return 1;
      ikm[i] = (uint8_t)v;
    }
    uint8_t out[32] = {0};
    if (!skey::hkdfSha256(ikm, 32, reinterpret_cast<const uint8_t*>(argv[3]), strlen(argv[3]), out, 32)) {
      return 1;
    }
    printf("%s\n", skey::bytesToHex(out, 32).c_str());
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "--ds3231") == 0 && argc == 9) {
    uint8_t regs[7];
    for (int i = 0; i < 7; ++i) regs[i] = (uint8_t)strtoul(argv[2 + i], nullptr, 16);
    uint32_t ep = 0;
    if (!skey::parseDs3231Registers(regs, ep)) return 1;
    printf("%u\n", ep);
    return 0;
  }

  testTotpRfc6238Vectors();
  testBase32ValidationAndDecoding();
  testDs3231Parser();
  testVaultCryptoAndMigration();
  testLockoutParsingCookieEscape();

  // matchesPasskeyAccount checks
  assert(skey::matchesPasskeyAccount("Google", "alice@gmail.com", "accounts.google.com", "alice@gmail.com", "Alice"));
  assert(skey::matchesPasskeyAccount("Google", "alice", "google.com", "alice@gmail.com", "Alice"));
  assert(skey::matchesPasskeyAccount("WebAuthn", "", "webauthn.io", "skey-test", "skey-test"));
  assert(!skey::matchesPasskeyAccount("Google", "bob@gmail.com", "accounts.google.com", "alice@gmail.com", "Alice"));
  assert(!skey::matchesPasskeyAccount("GitHub", "alice@gmail.com", "accounts.google.com", "alice@gmail.com", "Alice"));
  assert(!skey::matchesPasskeyAccount("My Account", "", "accounts.google.com", "alice@gmail.com", "Alice"));
  printf("[PASS] Passkey auto-match helper\n");

  // wipingAlloc / wipingRealloc / wipingFree checks
  {
    skey::wipingFree(nullptr);
    assert(skey::wipingAlloc(SIZE_MAX) == nullptr);
    assert(skey::wipingAlloc(SIZE_MAX - sizeof(skey::WipingBlockHeader) + 1) == nullptr);

    void* z = skey::wipingAlloc(0);
    skey::wipingFree(z);

    auto* p = static_cast<uint8_t*>(skey::wipingAlloc(32));
    assert(p != nullptr);
    assert(reinterpret_cast<uintptr_t>(p) % alignof(std::max_align_t) == 0);
    memset(p, 0xA5, 32);

    // Grow preserves prior 32 bytes
    p = static_cast<uint8_t*>(skey::wipingRealloc(p, 128));
    assert(p != nullptr);
    for (size_t i = 0; i < 32; ++i) assert(p[i] == 0xA5);

    // Shrink preserves first 16 bytes
    p = static_cast<uint8_t*>(skey::wipingRealloc(p, 16));
    assert(p != nullptr);
    for (size_t i = 0; i < 16; ++i) assert(p[i] == 0xA5);

    // OOM realloc returns nullptr and leaves old block intact
    assert(skey::wipingRealloc(p, SIZE_MAX) == nullptr);
    for (size_t i = 0; i < 16; ++i) assert(p[i] == 0xA5);

    // realloc(p, 0) frees and returns nullptr
    assert(skey::wipingRealloc(p, 0) == nullptr);

    // realloc(nullptr, 24) allocates
    auto* q = static_cast<uint8_t*>(skey::wipingRealloc(nullptr, 24));
    assert(q != nullptr);
    memset(q, 0x5A, 24);
    skey::wipingFree(q);
    printf("[PASS] Wiping heap allocator helpers\n");
  }

  printf("ALL C++ UNIT TESTS PASSED!\n");
  return 0;
}
