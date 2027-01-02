// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_CORE_H
#define SKEY_CORE_H

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
  #define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif

#if defined(__has_include) && !defined(CPPCHECK)
  #if __has_include("mbedtls/aes.h")
    #include "mbedtls/aes.h"
  #elif __has_include("mbedtls/private/aes.h")
    #include "mbedtls/private/aes.h"
  #else
    #error "Missing mbedTLS AES header"
  #endif
#else
  #include "mbedtls/aes.h"
#endif
#include "mbedtls/base64.h"
#include "mbedtls/md.h"

namespace skey {

static constexpr size_t   MAX_TOTP_SECRET_BYTES     = 128;
static constexpr size_t   MAX_TOTP_SECRET_INPUT_LEN = 208;
static constexpr uint32_t PBKDF2_ITERS              = 10000;

static const uint8_t LEGACY_V0_KEY[33] = "SKeyUltimateSecureKey256Bit_v107";

// ============================================================
// 1. Constant-time & Memory Safety
// ============================================================
inline void secureZero(void* ptr, size_t len) {
  if (!ptr || len == 0) return;
  volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
  while (len--) {
    *p++ = 0;
  }
}

struct ScopedStdStringWipe {
  std::string& s;
  ~ScopedStdStringWipe() {
    if (!s.empty()) secureZero(&s[0], s.size());
  }
};

inline bool ctEqual(const uint8_t* a, const uint8_t* b, size_t len) {
  if (len == 0) return true;
  if (!a || !b) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

inline bool ctEqualBytes(const char* a, size_t aLen, const char* b, size_t bLen) {
  if (aLen != bLen) return false;
  return ctEqual(reinterpret_cast<const uint8_t*>(a),
                 reinterpret_cast<const uint8_t*>(b), aLen);
}

inline uint32_t randomIndex(uint32_t bound, uint32_t (*rngFn)()) {
  if (bound <= 1 || !rngFn) return 0;
  const uint64_t space = 0x100000000ULL;
  const uint64_t limit = space - (space % static_cast<uint64_t>(bound));
  uint32_t r = 0;
  do {
    r = rngFn();
  } while (static_cast<uint64_t>(r) >= limit);
  return r % bound;
}

// ============================================================
// 2. Hex, SHA-256, HMAC-SHA256, HKDF-SHA256 & PBKDF2-HMAC-SHA256
// ============================================================
inline std::string bytesToHex(const uint8_t* data, size_t len) {
  static const char hexDigits[] = "0123456789abcdef";
  std::string out;
  out.resize(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out[i * 2]     = hexDigits[(data[i] >> 4) & 0x0F];
    out[i * 2 + 1] = hexDigits[data[i] & 0x0F];
  }
  return out;
}

inline std::string sha256HexBytes(const uint8_t* data, size_t len) {
  uint8_t hash[32] = {0};
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md) return "";
  static const uint8_t emptyByte = 0;
  const uint8_t* src = (len > 0 && data != nullptr) ? data : &emptyByte;
  if (mbedtls_md(md, src, len, hash) != 0) {
    secureZero(hash, sizeof(hash));
    return "";
  }
  std::string hex = bytesToHex(hash, sizeof(hash));
  secureZero(hash, sizeof(hash));
  return hex;
}

inline bool computeHmacSha256(const uint8_t key[32], const uint8_t* data, size_t len,
                               uint8_t out[32]) {
  if (!key || !out) return false;
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md) return false;
  static const uint8_t emptyByte = 0;
  const uint8_t* src = (len > 0 && data != nullptr) ? data : &emptyByte;
  return mbedtls_md_hmac(md, key, 32, src, len, out) == 0;
}

inline bool hkdfSha256(const uint8_t* ikm, size_t ikmLen,
                       const uint8_t* info, size_t infoLen,
                       uint8_t* out, size_t outLen) {
  if (!out || outLen == 0 || outLen > 255U * 32U) return false;
  if (ikmLen > 0 && !ikm) return false;
  if (infoLen > 0 && !info) return false;

  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md) return false;

  static const uint8_t emptyByte = 0;
  uint8_t zeroSalt[32] = {0};
  uint8_t prk[32] = {0};
  const uint8_t* ikmSrc = (ikmLen > 0) ? ikm : &emptyByte;
  if (mbedtls_md_hmac(md, zeroSalt, sizeof(zeroSalt), ikmSrc, ikmLen, prk) != 0) {
    secureZero(prk, sizeof(prk));
    return false;
  }

  uint8_t prev[32] = {0};
  uint8_t block[32] = {0};
  size_t prevLen = 0;
  size_t written = 0;
  uint8_t counter = 1;
  bool ok = true;

  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  if (mbedtls_md_setup(&ctx, md, 1) != 0) {
    ok = false;
  }

  while (ok && written < outLen) {
    if (mbedtls_md_hmac_starts(&ctx, prk, sizeof(prk)) != 0 ||
        (prevLen > 0 && mbedtls_md_hmac_update(&ctx, prev, prevLen) != 0) ||
        (infoLen > 0 && mbedtls_md_hmac_update(&ctx, info, infoLen) != 0) ||
        mbedtls_md_hmac_update(&ctx, &counter, 1) != 0 ||
        mbedtls_md_hmac_finish(&ctx, block) != 0) {
      ok = false;
      break;
    }
    size_t toCopy = outLen - written;
    if (toCopy > sizeof(block)) toCopy = sizeof(block);
    memcpy(out + written, block, toCopy);
    written += toCopy;
    memcpy(prev, block, sizeof(block));
    prevLen = sizeof(block);
    ++counter;
  }

  mbedtls_md_free(&ctx);
  secureZero(prk, sizeof(prk));
  secureZero(prev, sizeof(prev));
  secureZero(block, sizeof(block));
  if (!ok) secureZero(out, outLen);
  return ok;
}

inline bool pbkdf2HmacSha256(const uint8_t* password, size_t passLen,
                             const uint8_t* salt, size_t saltLen,
                             uint32_t iterations,
                             uint8_t* out, size_t outLen) {
  if (!out || outLen == 0 || iterations == 0) return false;
  if (passLen > 0 && !password) return false;
  if (saltLen > 0 && !salt) return false;

  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md) return false;

  static const uint8_t emptyByte = 0;
  const uint8_t* passSrc = (passLen > 0) ? password : &emptyByte;
  const uint8_t* saltSrc = (saltLen > 0) ? salt : &emptyByte;

  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  if (mbedtls_md_setup(&ctx, md, 1) != 0 ||
      mbedtls_md_hmac_starts(&ctx, passSrc, passLen) != 0) {
    mbedtls_md_free(&ctx);
    return false;
  }

  uint8_t u[32] = {0};
  uint8_t t[32] = {0};
  uint8_t beBlock[4] = {0};
  size_t offset = 0;
  uint32_t blockIdx = 1;
  bool ok = true;

  while (offset < outLen) {
    beBlock[0] = static_cast<uint8_t>((blockIdx >> 24) & 0xFF);
    beBlock[1] = static_cast<uint8_t>((blockIdx >> 16) & 0xFF);
    beBlock[2] = static_cast<uint8_t>((blockIdx >> 8) & 0xFF);
    beBlock[3] = static_cast<uint8_t>(blockIdx & 0xFF);

    if (mbedtls_md_hmac_reset(&ctx) != 0 ||
        (saltLen > 0 && mbedtls_md_hmac_update(&ctx, saltSrc, saltLen) != 0) ||
        mbedtls_md_hmac_update(&ctx, beBlock, sizeof(beBlock)) != 0 ||
        mbedtls_md_hmac_finish(&ctx, u) != 0) {
      ok = false;
      break;
    }
    memcpy(t, u, sizeof(t));

    for (uint32_t iter = 1; iter < iterations; ++iter) {
      if (mbedtls_md_hmac_reset(&ctx) != 0 ||
          mbedtls_md_hmac_update(&ctx, u, sizeof(u)) != 0 ||
          mbedtls_md_hmac_finish(&ctx, u) != 0) {
        ok = false;
        break;
      }
      for (size_t k = 0; k < sizeof(t); ++k) {
        t[k] ^= u[k];
      }
    }
    if (!ok) break;

    size_t toCopy = outLen - offset;
    if (toCopy > sizeof(t)) toCopy = sizeof(t);
    memcpy(out + offset, t, toCopy);
    offset += toCopy;
    ++blockIdx;
  }

  mbedtls_md_free(&ctx);
  secureZero(u, sizeof(u));
  secureZero(t, sizeof(t));
  secureZero(beBlock, sizeof(beBlock));
  if (!ok) secureZero(out, outLen);
  return ok;
}

// ============================================================
// 3. RFC 6238 / RFC 4226 TOTP-SHA1 & Base32
// ============================================================
inline std::string trimAscii(const std::string& s) {
  size_t start = 0;
  while (start < s.size()) {
    char c = s[start];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++start;
    else break;
  }
  size_t end = s.size();
  while (end > start) {
    char c = s[end - 1];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') --end;
    else break;
  }
  return s.substr(start, end - start);
}

inline size_t matchIgnorableTotpSpace(const std::string& s, size_t pos) {
  if (pos >= s.size()) return 0;
  uint8_t b0 = static_cast<uint8_t>(s[pos]);
  if (b0 == ' ' || b0 == '\t' || b0 == '\r' || b0 == '\n') {
    return 1;
  }
  if (b0 == 0xC2U && pos + 1 < s.size()) {
    uint8_t b1 = static_cast<uint8_t>(s[pos + 1]);
    if (b1 == 0xA0U) return 2; // U+00A0 NBSP
  } else if (pos + 2 < s.size()) {
    uint8_t b1 = static_cast<uint8_t>(s[pos + 1]);
    uint8_t b2 = static_cast<uint8_t>(s[pos + 2]);
    if (b0 == 0xE2U && b1 == 0x80U && b2 >= 0x8BU && b2 <= 0x8DU) {
      return 3; // U+200B..U+200D ZWSP / ZWNJ / ZWJ
    }
    if (b0 == 0xE2U && b1 == 0x81U && b2 == 0xA0U) {
      return 3; // U+2060 Word Joiner
    }
    if (b0 == 0xE3U && b1 == 0x80U && b2 == 0x80U) {
      return 3; // U+3000 Ideographic / fullwidth space
    }
    if (b0 == 0xEFU && b1 == 0xBBU && b2 == 0xBFU) {
      return 3; // U+FEFF BOM / ZWNBSP
    }
  }
  return 0;
}

inline bool isOnlyIgnorableTotpSpace(const std::string& s) {
  size_t i = 0;
  while (i < s.size()) {
    size_t spLen = matchIgnorableTotpSpace(s, i);
    if (spLen == 0) return false;
    i += spLen;
  }
  return true;
}

inline std::string normalizeTotpSecretStr(const std::string& raw) {
  std::string out;
  out.reserve(raw.size());
  for (size_t i = 0; i < raw.size();) {
    size_t spLen = matchIgnorableTotpSpace(raw, i);
    if (spLen > 0) {
      i += spLen;
      continue;
    }
    char c = raw[i++];
    if (c == '-') continue;
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - ('a' - 'A'));
    out.push_back(c);
  }
  return out;
}

inline bool isValidTotpSecretStr(const std::string& raw) {
  if (isOnlyIgnorableTotpSpace(raw)) return true;

  std::string norm = normalizeTotpSecretStr(raw);
  ScopedStdStringWipe wipeNorm{norm};
  if (norm.empty() || norm.size() > MAX_TOTP_SECRET_INPUT_LEN) return false;

  size_t dataChars = 0;
  size_t padChars = 0;
  bool paddingStarted = false;
  for (size_t i = 0; i < norm.size(); ++i) {
    char c = norm[i];
    if (c == '=') {
      paddingStarted = true;
      ++padChars;
      continue;
    }
    if (paddingStarted) return false;
    if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) return false;
    ++dataChars;
  }

  if (dataChars == 0) return false;
  size_t rem = dataChars % 8;
  if (rem == 1 || rem == 3 || rem == 6) return false;
  if (padChars > 0) {
    if (rem == 0 || padChars > 6 || ((dataChars + padChars) % 8) != 0) return false;
  }
  if ((dataChars * 5) / 8 > MAX_TOTP_SECRET_BYTES) return false;
  return true;
}

inline int base32Decode(const std::string& normalized, uint8_t* out, size_t maxLen) {
  if (!out || maxLen == 0 || normalized.empty()) return -1;
  uint32_t buffer = 0;
  int bitsLeft = 0;
  size_t count = 0;
  bool paddingStarted = false;

  for (size_t i = 0; i < normalized.size(); ++i) {
    char c = normalized[i];
    if (c == '=') {
      paddingStarted = true;
      continue;
    }
    if (paddingStarted) return -1;

    uint32_t val = 0;
    if (c >= 'A' && c <= 'Z') {
      val = static_cast<uint32_t>(c - 'A');
    } else if (c >= '2' && c <= '7') {
      val = static_cast<uint32_t>(26 + (c - '2'));
    } else {
      return -1;
    }

    buffer = (buffer << 5) | val;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      if (count >= maxLen) {
        secureZero(out, maxLen);
        return -1;
      }
      out[count++] = static_cast<uint8_t>((buffer >> (bitsLeft - 8)) & 0xFFU);
      bitsLeft -= 8;
    }
  }
  if (count == 0) return -1;
  return static_cast<int>(count);
}

inline bool computeTotpSha1(const uint8_t* secret, size_t secretLen,
                            uint64_t utcEpoch, uint32_t timeStep,
                            uint32_t& outCode) {
  outCode = 0;
  if (!secret || secretLen == 0 || timeStep == 0) return false;
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
  if (!md) return false;

  uint64_t counter = utcEpoch / static_cast<uint64_t>(timeStep);
  uint8_t msg[8];
  for (int i = 7; i >= 0; --i) {
    msg[i] = static_cast<uint8_t>(counter & 0xFFU);
    counter >>= 8;
  }

  uint8_t hmac[20] = {0};
  if (mbedtls_md_hmac(md, secret, secretLen, msg, sizeof(msg), hmac) != 0) {
    secureZero(hmac, sizeof(hmac));
    return false;
  }

  uint8_t offset = hmac[19] & 0x0FU;
  uint32_t binCode = (static_cast<uint32_t>(hmac[offset] & 0x7FU) << 24) |
                     (static_cast<uint32_t>(hmac[offset + 1]) << 16) |
                     (static_cast<uint32_t>(hmac[offset + 2]) << 8) |
                     static_cast<uint32_t>(hmac[offset + 3]);
  outCode = binCode % 1000000UL;
  secureZero(hmac, sizeof(hmac));
  return true;
}

inline bool generateTotpCode(const std::string& secret, uint64_t utcEpoch, char outCode[7]) {
  if (!outCode) return false;
  outCode[0] = '\0';
  if (isOnlyIgnorableTotpSpace(secret) || !isValidTotpSecretStr(secret)) return false;

  std::string norm = normalizeTotpSecretStr(secret);
  ScopedStdStringWipe wipeNorm{norm};
  uint8_t secretBytes[MAX_TOTP_SECRET_BYTES] = {0};
  int secretLen = base32Decode(norm, secretBytes, sizeof(secretBytes));
  if (secretLen <= 0) {
    secureZero(secretBytes, sizeof(secretBytes));
    return false;
  }

  uint32_t code = 0;
  bool ok = computeTotpSha1(secretBytes, static_cast<size_t>(secretLen), utcEpoch, 30U, code);
  secureZero(secretBytes, sizeof(secretBytes));
  if (!ok) return false;

  snprintf(outCode, 7, "%06lu", static_cast<unsigned long>(code % 1000000UL));
  return true;
}

// ============================================================
// 4. Validated DS3231 Register Parser
// ============================================================
inline bool isLeapYear(uint16_t year) {
  return (year % 4U == 0U && year % 100U != 0U) || (year % 400U == 0U);
}

inline uint8_t daysInMonth(uint16_t year, uint8_t month) {
  static const uint8_t kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  if (month < 1 || month > 12) return 0;
  if (month == 2 && isLeapYear(year)) return 29;
  return kDays[month - 1];
}

inline bool decodeBcdByte(uint8_t bcd, uint8_t& out) {
  uint8_t lo = bcd & 0x0FU;
  uint8_t hi = (bcd >> 4) & 0x0FU;
  if (lo > 9U || hi > 9U) return false;
  out = static_cast<uint8_t>(hi * 10U + lo);
  return true;
}

inline bool parseDs3231Registers(const uint8_t regs[7], uint32_t& outUtcEpoch) {
  outUtcEpoch = 0;
  if (!regs) return false;

  // Reserved-0 bits in DS3231 registers 0x00, 0x01, 0x02, 0x04, 0x05.
  if ((regs[0] & 0x80U) != 0 || (regs[1] & 0x80U) != 0 ||
      (regs[2] & 0x80U) != 0 || (regs[4] & 0xC0U) != 0 ||
      (regs[5] & 0x60U) != 0) {
    return false;
  }

  uint8_t sec = 0;
  uint8_t min = 0;
  uint8_t hour = 0;
  uint8_t day = 0;
  uint8_t month = 0;
  uint8_t yearOff = 0;

  if (!decodeBcdByte(regs[0] & 0x7FU, sec) || sec > 59U) return false;
  if (!decodeBcdByte(regs[1] & 0x7FU, min) || min > 59U) return false;

  if ((regs[2] & 0x40U) != 0) {
    // 12-hour mode: bit 5 is PM (1) / AM (0), bits 4..0 are BCD 01..12
    uint8_t h12 = 0;
    if (!decodeBcdByte(regs[2] & 0x1FU, h12) || h12 < 1U || h12 > 12U) return false;
    bool isPm = (regs[2] & 0x20U) != 0;
    if (isPm) {
      hour = (h12 == 12U) ? 12U : static_cast<uint8_t>(h12 + 12U);
    } else {
      hour = (h12 == 12U) ? 0U : h12;
    }
  } else {
    // 24-hour mode
    if (!decodeBcdByte(regs[2] & 0x3FU, hour) || hour > 23U) return false;
  }

  if (!decodeBcdByte(regs[5] & 0x1FU, month) || month < 1U || month > 12U) return false;
  if (!decodeBcdByte(regs[6], yearOff) || yearOff > 99U) return false;
  uint16_t year = static_cast<uint16_t>(2000U + yearOff);

  if (!decodeBcdByte(regs[4] & 0x3FU, day) || day < 1U || day > daysInMonth(year, month)) {
    return false;
  }

  uint32_t days = 10957U; // Days from 1970-01-01 to 2000-01-01
  for (uint16_t y = 2000U; y < year; ++y) {
    days += isLeapYear(y) ? 366U : 365U;
  }
  for (uint8_t m = 1U; m < month; ++m) {
    days += daysInMonth(year, m);
  }
  days += static_cast<uint32_t>(day - 1U);

  outUtcEpoch = days * 86400UL +
                static_cast<uint32_t>(hour) * 3600UL +
                static_cast<uint32_t>(min) * 60UL +
                static_cast<uint32_t>(sec);
  return true;
}

// ============================================================
// 5. Vault Encryption, Decryption & Legacy Migration
// ============================================================
inline std::string base64EncodeBytes(const uint8_t* data, size_t len) {
  if (!data && len > 0) return "";
  size_t outLen = 0;
  int rc = mbedtls_base64_encode(nullptr, 0, &outLen, data, len);
  if ((rc != 0 && rc != MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL) || outLen == 0) return "";
  std::vector<uint8_t> buf(outLen + 1, 0);
  if (mbedtls_base64_encode(buf.data(), buf.size(), &outLen, data, len) != 0) {
    secureZero(buf.data(), buf.size());
    return "";
  }
  std::string r(reinterpret_cast<const char*>(buf.data()), outLen);
  secureZero(buf.data(), buf.size());
  return r;
}

inline bool base64DecodeBytes(const std::string& in, std::vector<uint8_t>& out) {
  out.clear();
  if (in.empty()) return false;
  size_t outLen = 0;
  int rc = mbedtls_base64_decode(nullptr, 0, &outLen,
                                 reinterpret_cast<const uint8_t*>(in.data()), in.size());
  if (rc != MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL || outLen == 0) return false;
  out.assign(outLen, 0);
  if (mbedtls_base64_decode(out.data(), out.size(), &outLen,
                            reinterpret_cast<const uint8_t*>(in.data()), in.size()) != 0) {
    secureZero(out.data(), out.size());
    out.clear();
    return false;
  }
  out.resize(outLen);
  return true;
}

inline bool verifyAndStripPkcs7(const uint8_t* plain, size_t len, size_t& outPlainLen) {
  outPlainLen = 0;
  if (!plain || len < 16 || (len % 16) != 0) return false;
  uint8_t pad = plain[len - 1];
  uint8_t bad = 0;
  bad |= static_cast<uint8_t>(pad == 0);
  bad |= static_cast<uint8_t>(pad > 16);
  for (size_t i = 0; i < 16; ++i) {
    uint8_t expectedMask = static_cast<uint8_t>(i < static_cast<size_t>(pad) ? 0xFF : 0x00);
    uint8_t b = plain[len - 1U - i];
    bad |= static_cast<uint8_t>((b ^ pad) & expectedMask);
  }
  if (bad != 0) return false;
  outPlainLen = len - static_cast<size_t>(pad);
  return true;
}

inline bool isValidUtf8Plaintext(const uint8_t* data, size_t len) {
  if (!data || len == 0) return false;
  size_t i = 0;
  while (i < len) {
    uint8_t c = data[i];
    if (c < 0x80U) {
      if (c == 0x00U || c == 0x7FU) return false;
      if (c < 0x20U && c != '\t' && c != '\n' && c != '\r') return false;
      ++i;
      continue;
    }
    uint32_t cp = 0;
    size_t extra = 0;
    if ((c & 0xE0U) == 0xC0U) {
      if (c < 0xC2U) return false; // overlong
      cp = c & 0x1FU;
      extra = 1;
    } else if ((c & 0xF0U) == 0xE0U) {
      cp = c & 0x0FU;
      extra = 2;
    } else if ((c & 0xF8U) == 0xF0U) {
      if (c > 0xF4U) return false;
      cp = c & 0x07U;
      extra = 3;
    } else {
      return false;
    }
    if (i + extra >= len) return false;
    for (size_t j = 1; j <= extra; ++j) {
      uint8_t cont = data[i + j];
      if ((cont & 0xC0U) != 0x80U) return false;
      cp = (cp << 6) | (cont & 0x3FU);
    }
    if (extra == 2 && (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU))) return false;
    if (extra == 3 && (cp < 0x10000U || cp > 0x10FFFFU)) return false;
    i += 1 + extra;
  }
  return true;
}

inline bool hasEmbeddedNul(const uint8_t* data, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    if (data[i] == 0x00U) return true;
  }
  return false;
}

inline bool encryptAuthenticated(const std::string& pt,
                                 const uint8_t aesKey[32],
                                 const uint8_t hmacKey[32],
                                 uint8_t version,
                                 void (*fillRandom)(uint8_t*, size_t),
                                 std::string& outB64) {
  outB64.clear();
  if ((version != 0x02 && version != 0x03) || pt.empty() || pt.size() > 65536U ||
      !aesKey || !hmacKey || !fillRandom) {
    return false;
  }

  uint8_t iv[16];
  fillRandom(iv, sizeof(iv));
  uint8_t ivCopy[16];
  memcpy(ivCopy, iv, sizeof(iv));

  size_t pLen = pt.size();
  size_t pad = 16U - (pLen % 16U);
  size_t cLen = pLen + pad;
  std::vector<uint8_t> inB(cLen, static_cast<uint8_t>(pad));
  std::copy(pt.begin(), pt.end(), inB.begin());

  size_t preHmacLen = 1U + 16U + cLen;
  std::vector<uint8_t> finalBuf(preHmacLen + 32U, 0);
  finalBuf[0] = version;
  memcpy(finalBuf.data() + 1, iv, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  bool ok = (mbedtls_aes_setkey_enc(&aes, aesKey, 256) == 0) &&
            (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, cLen, ivCopy,
                                   inB.data(), finalBuf.data() + 17) == 0);
  mbedtls_aes_free(&aes);
  secureZero(inB.data(), inB.size());
  secureZero(ivCopy, sizeof(ivCopy));
  secureZero(iv, sizeof(iv));

  if (ok) {
    ok = computeHmacSha256(hmacKey, finalBuf.data(), preHmacLen, finalBuf.data() + preHmacLen);
  }
  if (ok) {
    outB64 = base64EncodeBytes(finalBuf.data(), finalBuf.size());
    ok = !outB64.empty();
  }

  secureZero(finalBuf.data(), finalBuf.size());
  return ok;
}

inline bool decryptAuthenticated(const std::string& cb64,
                                 const uint8_t aesKey[32],
                                 const uint8_t hmacKey[32],
                                 uint8_t expectedVersion,
                                 std::string& outPlain) {
  outPlain.clear();
  if (cb64.empty() || !aesKey || !hmacKey) return false;

  std::vector<uint8_t> buf;
  if (!base64DecodeBytes(cb64, buf)) return false;

  // Minimum: version(1) + IV(16) + 1 block(16) + HMAC(32) = 65 bytes
  if (buf.size() < 65U || buf[0] != expectedVersion) {
    secureZero(buf.data(), buf.size());
    return false;
  }

  size_t preHmacLen = buf.size() - 32U;
  size_t cLen = preHmacLen - 17U;
  if ((cLen % 16U) != 0U) {
    secureZero(buf.data(), buf.size());
    return false;
  }

  uint8_t calcHmac[32] = {0};
  bool hmacOk = computeHmacSha256(hmacKey, buf.data(), preHmacLen, calcHmac) &&
                ctEqual(calcHmac, buf.data() + preHmacLen, 32U);
  secureZero(calcHmac, sizeof(calcHmac));
  if (!hmacOk) {
    secureZero(buf.data(), buf.size());
    return false;
  }

  uint8_t iv[16];
  memcpy(iv, buf.data() + 1, 16);
  std::vector<uint8_t> plainB(cLen, 0);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  bool decOk = (mbedtls_aes_setkey_dec(&aes, aesKey, 256) == 0) &&
               (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cLen, iv,
                                      buf.data() + 17, plainB.data()) == 0);
  mbedtls_aes_free(&aes);
  secureZero(iv, sizeof(iv));
  secureZero(buf.data(), buf.size());

  size_t plainLen = 0;
  bool padOk = decOk && verifyAndStripPkcs7(plainB.data(), cLen, plainLen) &&
               plainLen > 0 && !hasEmbeddedNul(plainB.data(), plainLen);
  if (padOk) {
    outPlain.assign(reinterpret_cast<const char*>(plainB.data()), plainLen);
  }
  secureZero(plainB.data(), plainB.size());
  return padOk;
}

inline bool decryptLegacyV1(const std::string& cb64, const uint8_t key[32], std::string& outPlain) {
  outPlain.clear();
  if (cb64.empty() || !key) return false;
  std::vector<uint8_t> combined;
  if (!base64DecodeBytes(cb64, combined)) return false;
  if (combined.size() < 32U || ((combined.size() - 16U) % 16U) != 0U) {
    secureZero(combined.data(), combined.size());
    return false;
  }

  uint8_t iv[16];
  memcpy(iv, combined.data(), 16);
  size_t cLen = combined.size() - 16U;
  std::vector<uint8_t> plainB(cLen, 0);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  bool decOk = (mbedtls_aes_setkey_dec(&aes, key, 256) == 0) &&
               (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cLen, iv,
                                      combined.data() + 16, plainB.data()) == 0);
  mbedtls_aes_free(&aes);
  secureZero(iv, sizeof(iv));
  secureZero(combined.data(), combined.size());

  size_t plainLen = 0;
  bool ok = decOk && verifyAndStripPkcs7(plainB.data(), cLen, plainLen) &&
            plainLen > 0 && isValidUtf8Plaintext(plainB.data(), plainLen);
  if (ok) {
    outPlain.assign(reinterpret_cast<const char*>(plainB.data()), plainLen);
  }
  secureZero(plainB.data(), plainB.size());
  return ok;
}

inline bool decryptLegacyV0(const std::string& cb64, std::string& outPlain) {
  outPlain.clear();
  if (cb64.empty()) return false;
  std::vector<uint8_t> cipher;
  if (!base64DecodeBytes(cb64, cipher)) return false;
  if (cipher.size() < 16U || (cipher.size() % 16U) != 0U) {
    secureZero(cipher.data(), cipher.size());
    return false;
  }

  std::vector<uint8_t> plain(cipher.size(), 0);
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  bool decOk = (mbedtls_aes_setkey_dec(&aes, LEGACY_V0_KEY, 256) == 0);
  if (decOk) {
    for (size_t offset = 0; offset < cipher.size(); offset += 16U) {
      if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT,
                                cipher.data() + offset, plain.data() + offset) != 0) {
        decOk = false;
        break;
      }
    }
  }
  mbedtls_aes_free(&aes);
  secureZero(cipher.data(), cipher.size());

  size_t plainLen = 0;
  bool ok = decOk && verifyAndStripPkcs7(plain.data(), plain.size(), plainLen) &&
            plainLen > 0 && isValidUtf8Plaintext(plain.data(), plainLen);
  if (ok) {
    outPlain.assign(reinterpret_cast<const char*>(plain.data()), plainLen);
  }
  secureZero(plain.data(), plain.size());
  return ok;
}

inline bool decryptVaultFieldCore(const std::string& cb64,
                                  const uint8_t aesKey[32],
                                  const uint8_t hmacKey[32],
                                  const uint8_t deviceMasterKey[32],
                                  bool allowLegacyMigration,
                                  std::string& outPlain,
                                  bool* needsMigration = nullptr) {
  if (needsMigration) *needsMigration = false;
  outPlain.clear();
  if (cb64.empty()) return true;

  if (decryptAuthenticated(cb64, aesKey, hmacKey, 0x03, outPlain)) {
    return true;
  }
  if (!allowLegacyMigration) {
    return false;
  }

  std::string cand;
  ScopedStdStringWipe wipeCand{cand};
  // v2.0.5 (commit b843e16) encrypted v2 fields with aesKey. Require valid UTF-8
  // plaintext so a v2.0.4 deviceMasterKey ciphertext cannot accidentally pass via
  // 1/256 random padding collision.
  if (decryptAuthenticated(cb64, aesKey, hmacKey, 0x02, cand)) {
    if (isValidUtf8Plaintext(reinterpret_cast<const uint8_t*>(cand.data()), cand.size())) {
      outPlain.swap(cand);
      if (needsMigration) *needsMigration = true;
      return true;
    }
    secureZero(&cand[0], cand.size());
    cand.clear();
  }

  // v2.0.4 encrypted v2 fields with deviceMasterKey.
  if (decryptAuthenticated(cb64, deviceMasterKey, hmacKey, 0x02, cand)) {
    outPlain.swap(cand);
    if (needsMigration) *needsMigration = true;
    return true;
  }

  // Legacy v1 CBC (deviceMasterKey only; never aesKey).
  if (decryptLegacyV1(cb64, deviceMasterKey, cand)) {
    outPlain.swap(cand);
    if (needsMigration) *needsMigration = true;
    return true;
  }

  // Alpha v0 ECB (hardcoded LEGACY_V0_KEY).
  if (decryptLegacyV0(cb64, cand)) {
    outPlain.swap(cand);
    if (needsMigration) *needsMigration = true;
    return true;
  }

  return false;
}

// ============================================================
// 6. Lockout, Strict Parsing, Cookie & HTML Escape Helpers
// ============================================================
static constexpr uint32_t LOCK_EPOCH_UNAVAILABLE = 0xFFFFFFFFU;

inline uint32_t getLockMs(int failCount) {
  if (failCount < 5)  return 0UL;
  if (failCount < 10) return 1UL  * 60UL * 1000UL;
  if (failCount < 15) return 10UL * 60UL * 1000UL;
  if (failCount < 20) return 60UL * 60UL * 1000UL;
  return                     24UL * 60UL * 60UL * 1000UL;
}

inline bool isTimeActive(uint32_t untilMs, uint32_t nowMs) {
  return untilMs != 0U && static_cast<int32_t>(untilMs - nowMs) > 0;
}

inline uint32_t computeLockEndEpoch(uint32_t nowEpoch, uint32_t lockSec) {
  if (lockSec == 0U) return 0U;
  if (nowEpoch == 0U) return LOCK_EPOCH_UNAVAILABLE;
  if (nowEpoch >= LOCK_EPOCH_UNAVAILABLE - lockSec) return LOCK_EPOCH_UNAVAILABLE;
  return nowEpoch + lockSec;
}

inline uint32_t clampRemainingLockSec(uint32_t endEpoch, uint32_t nowEpoch, int failCount) {
  if (endEpoch == 0U) return 0U;
  uint32_t maxSec = getLockMs(failCount) / 1000UL;
  if (maxSec == 0U) maxSec = 86400UL;
  if (maxSec > 86400UL) maxSec = 86400UL;
  if (endEpoch == LOCK_EPOCH_UNAVAILABLE) return maxSec;
  if (endEpoch <= nowEpoch) return 0U;
  uint32_t diff = endEpoch - nowEpoch;
  return (diff > maxSec) ? maxSec : diff;
}

inline bool parseStrictInt(const std::string& s, long& out, long minVal, long maxVal) {
  out = 0;
  if (s.empty()) return false;
  char first = s[0];
  if (first != '-' && first != '+' && (first < '0' || first > '9')) return false;
  if ((first == '-' || first == '+') && s.size() == 1) return false;
  for (size_t i = 1; i < s.size(); ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
  }
  char* endPtr = nullptr;
  errno = 0;
  long val = strtol(s.c_str(), &endPtr, 10);
  if (errno != 0 || endPtr != s.c_str() + s.size()) return false;
  if (val < minVal || val > maxVal) return false;
  out = val;
  return true;
}

inline bool parseStrictUint32(const std::string& s, uint32_t& out, uint32_t minVal, uint32_t maxVal) {
  out = 0;
  if (s.empty()) return false;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
  }
  char* endPtr = nullptr;
  errno = 0;
  unsigned long long val = strtoull(s.c_str(), &endPtr, 10);
  if (errno != 0 || endPtr != s.c_str() + s.size()) return false;
  if (val < minVal || val > maxVal) return false;
  out = static_cast<uint32_t>(val);
  return true;
}

inline bool extractCookieValue(const std::string& cookieHeader, const std::string& name,
                               std::string& outValue) {
  outValue.clear();
  if (cookieHeader.empty() || name.empty()) return false;
  size_t pos = 0;
  while (pos <= cookieHeader.size()) {
    size_t semi = cookieHeader.find(';', pos);
    size_t len = (semi == std::string::npos) ? (cookieHeader.size() - pos) : (semi - pos);
    std::string part = trimAscii(cookieHeader.substr(pos, len));
    size_t eq = part.find('=');
    if (eq != std::string::npos) {
      std::string key = trimAscii(part.substr(0, eq));
      if (key == name) {
        outValue = trimAscii(part.substr(eq + 1));
        return true;
      }
    }
    if (semi == std::string::npos) break;
    pos = semi + 1;
  }
  return false;
}

inline std::string escapeHtmlStr(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 16);
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    switch (c) {
      case '&':  out += "&amp;";  break;
      case '<':  out += "&lt;";   break;
      case '>':  out += "&gt;";   break;
      case '"':  out += "&quot;"; break;
      case '\'': out += "&#39;";  break;
      default:   out.push_back(c); break;
    }
  }
  return out;
}

inline bool isPrintableAscii(const std::string& s) {
  for (size_t i = 0; i < s.size(); ++i) {
    uint8_t c = static_cast<uint8_t>(s[i]);
    if (c < 0x20U || c > 0x7EU) return false;
  }
  return true;
}

struct HidKeyStroke {
  uint8_t modifiers; // 0x02 = Left Shift, 0x00 = none
  uint8_t keycode;   // USB HID Usage Page 0x07 keycode
};

inline bool asciiToHidKey(char c, HidKeyStroke& out, bool capsLockOn = false) {
  static constexpr uint8_t kShift = 0x80U;
  static constexpr uint8_t kAsciiToHid[95] = {
    0x2CU,                  // 0x20 ' '
    0x1EU | kShift,         // 0x21 '!'
    0x34U | kShift,         // 0x22 '"'
    0x20U | kShift,         // 0x23 '#'
    0x21U | kShift,         // 0x24 '$'
    0x22U | kShift,         // 0x25 '%'
    0x24U | kShift,         // 0x26 '&'
    0x34U,                  // 0x27 '\''
    0x26U | kShift,         // 0x28 '('
    0x27U | kShift,         // 0x29 ')'
    0x25U | kShift,         // 0x2A '*'
    0x2EU | kShift,         // 0x2B '+'
    0x36U,                  // 0x2C ','
    0x2DU,                  // 0x2D '-'
    0x37U,                  // 0x2E '.'
    0x38U,                  // 0x2F '/'
    0x27U,                  // 0x30 '0'
    0x1EU,                  // 0x31 '1'
    0x1FU,                  // 0x32 '2'
    0x20U,                  // 0x33 '3'
    0x21U,                  // 0x34 '4'
    0x22U,                  // 0x35 '5'
    0x23U,                  // 0x36 '6'
    0x24U,                  // 0x37 '7'
    0x25U,                  // 0x38 '8'
    0x26U,                  // 0x39 '9'
    0x33U | kShift,         // 0x3A ':'
    0x33U,                  // 0x3B ';'
    0x36U | kShift,         // 0x3C '<'
    0x2EU,                  // 0x3D '='
    0x37U | kShift,         // 0x3E '>'
    0x38U | kShift,         // 0x3F '?'
    0x1FU | kShift,         // 0x40 '@'
    0x04U | kShift, 0x05U | kShift, 0x06U | kShift, 0x07U | kShift, // A-D
    0x08U | kShift, 0x09U | kShift, 0x0AU | kShift, 0x0BU | kShift, // E-H
    0x0CU | kShift, 0x0DU | kShift, 0x0EU | kShift, 0x0FU | kShift, // I-L
    0x10U | kShift, 0x11U | kShift, 0x12U | kShift, 0x13U | kShift, // M-P
    0x14U | kShift, 0x15U | kShift, 0x16U | kShift, 0x17U | kShift, // Q-T
    0x18U | kShift, 0x19U | kShift, 0x1AU | kShift, 0x1BU | kShift, // U-X
    0x1CU | kShift, 0x1DU | kShift,                                 // Y-Z
    0x2FU,                  // 0x5B '['
    0x31U,                  // 0x5C '\\'
    0x30U,                  // 0x5D ']'
    0x23U | kShift,         // 0x5E '^'
    0x2DU | kShift,         // 0x5F '_'
    0x35U,                  // 0x60 '`'
    0x04U, 0x05U, 0x06U, 0x07U, // a-d
    0x08U, 0x09U, 0x0AU, 0x0BU, // e-h
    0x0CU, 0x0DU, 0x0EU, 0x0FU, // i-l
    0x10U, 0x11U, 0x12U, 0x13U, // m-p
    0x14U, 0x15U, 0x16U, 0x17U, // q-t
    0x18U, 0x19U, 0x1AU, 0x1BU, // u-x
    0x1CU, 0x1DU,               // y-z
    0x2FU | kShift,         // 0x7B '{'
    0x31U | kShift,         // 0x7C '|'
    0x30U | kShift,         // 0x7D '}'
    0x35U | kShift          // 0x7E '~'
  };
  uint8_t uc = static_cast<uint8_t>(c);
  if (uc < 0x20U || uc > 0x7EU) {
    out.modifiers = 0;
    out.keycode = 0;
    return false;
  }
  uint8_t entry = kAsciiToHid[uc - 0x20U];
  out.modifiers = (entry & kShift) ? 0x02U : 0x00U;
  if (capsLockOn && ((uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z'))) {
    out.modifiers ^= 0x02U;
  }
  out.keycode = static_cast<uint8_t>(entry & 0x7FU);
  return true;
}

inline bool digitToHidKeypadKey(char c, HidKeyStroke& out) {
  if (c >= '1' && c <= '9') {
    out.modifiers = 0x00U;
    out.keycode = static_cast<uint8_t>(0x59U + (c - '1'));
    return true;
  }
  if (c == '0') {
    out.modifiers = 0x00U;
    out.keycode = 0x62U;
    return true;
  }
  out.modifiers = 0x00U;
  out.keycode = 0x00U;
  return false;
}

inline bool validateLabelUtf8(const std::string& s, size_t maxCodepoints, size_t maxBytes) {
  if (s.empty() || s.size() > maxBytes) return false;
  size_t i = 0;
  size_t codepoints = 0;
  while (i < s.size()) {
    uint8_t c = static_cast<uint8_t>(s[i]);
    if (c < 0x80U) {
      if (c < 0x20U || c == 0x7FU) return false;
      ++i;
      ++codepoints;
      continue;
    }
    uint32_t cp = 0;
    size_t extra = 0;
    if ((c & 0xE0U) == 0xC0U) {
      if (c < 0xC2U) return false; // overlong
      cp = c & 0x1FU;
      extra = 1;
    } else if ((c & 0xF0U) == 0xE0U) {
      cp = c & 0x0FU;
      extra = 2;
    } else if ((c & 0xF8U) == 0xF0U) {
      if (c > 0xF4U) return false;
      cp = c & 0x07U;
      extra = 3;
    } else {
      return false;
    }
    if (i + extra >= s.size()) return false;
    for (size_t j = 1; j <= extra; ++j) {
      uint8_t cont = static_cast<uint8_t>(s[i + j]);
      if ((cont & 0xC0U) != 0x80U) return false;
      cp = (cp << 6) | (cont & 0x3FU);
    }
    if (extra == 2 && (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU))) return false;
    if (extra == 3 && (cp < 0x10000U || cp > 0x10FFFFU)) return false;
    i += 1 + extra;
    ++codepoints;
  }
  return codepoints > 0 && codepoints <= maxCodepoints;
}

inline std::string asciiLowerTrim(const char* s) {
  if (!s) return "";
  std::string out;
  size_t len = strlen(s);
  size_t a = 0, b = len;
  while (a < b && static_cast<unsigned char>(s[a]) <= 0x20U) ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= 0x20U) --b;
  out.reserve(b - a);
  for (size_t i = a; i < b; ++i) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
    out.push_back(static_cast<char>(c));
  }
  return out;
}

inline bool isGenericDomainToken(const std::string& t) {
  static const char* const kGen[] = {
    "www", "accounts", "account", "login", "auth", "myaccount",
    "app", "web", "mail", "portal", "sso", "signin", "oauth",
    "com", "org", "net", "dev", "gov", "edu", "cloud"
  };
  for (const char* g : kGen) {
    if (t == g) return true;
  }
  return false;
}

inline std::string emailLocalPart(const std::string& s) {
  size_t at = s.find('@');
  return (at == std::string::npos) ? s : s.substr(0, at);
}

inline bool accountUserMatches(const std::string& accU,
                               const std::string& rkU,
                               const std::string& rkD) {
  if (accU.empty() || (rkU.empty() && rkD.empty())) return true;
  std::string accLocal = emailLocalPart(accU);
  auto matchOne = [&](const std::string& cand) -> bool {
    if (cand.empty()) return false;
    if (accU == cand) return true;
    std::string cLocal = emailLocalPart(cand);
    bool accHasAt = (accU.find('@') != std::string::npos);
    bool candHasAt = (cand.find('@') != std::string::npos);
    if (accHasAt && candHasAt) return false;
    return !accLocal.empty() && accLocal == cLocal;
  };
  return matchOne(rkU) || matchOne(rkD);
}

inline bool matchesPasskeyAccount(const char* accLabel, const char* accUser,
                                  const char* rkRpId, const char* rkUser,
                                  const char* rkDisp) {
  std::string lbl = asciiLowerTrim(accLabel);
  std::string rp  = asciiLowerTrim(rkRpId);
  if (lbl.empty() || rp.empty()) return false;

  bool serviceMatch = (lbl.find(rp) != std::string::npos);
  if (!serviceMatch) {
    size_t i = 0;
    while (i < rp.size()) {
      while (i < rp.size() && (rp[i] == '.' || rp[i] == '-' || rp[i] == '_')) ++i;
      size_t start = i;
      while (i < rp.size() && rp[i] != '.' && rp[i] != '-' && rp[i] != '_') ++i;
      if (i > start) {
        std::string tok = rp.substr(start, i - start);
        if (tok.size() >= 3 && !isGenericDomainToken(tok) &&
            lbl.find(tok) != std::string::npos) {
          serviceMatch = true;
          break;
        }
      }
    }
  }
  if (!serviceMatch) return false;
  return accountUserMatches(asciiLowerTrim(accUser),
                            asciiLowerTrim(rkUser),
                            asciiLowerTrim(rkDisp));
}

// ============================================================
// Wiping heap allocator helpers (exact-size secureZero on free/realloc)
// ============================================================
struct alignas(std::max_align_t) WipingBlockHeader {
  size_t size;
};

inline void* wipingAlloc(size_t size) {
  if (size > SIZE_MAX - sizeof(WipingBlockHeader)) return nullptr;
  void* raw = std::malloc(sizeof(WipingBlockHeader) + size);
  if (!raw) return nullptr;
  auto* hdr = static_cast<WipingBlockHeader*>(raw);
  hdr->size = size;
  return static_cast<uint8_t*>(raw) + sizeof(WipingBlockHeader);
}

inline void wipingFree(void* ptr) {
  if (!ptr) return;
  auto* hdr = reinterpret_cast<WipingBlockHeader*>(
      static_cast<uint8_t*>(ptr) - sizeof(WipingBlockHeader));
  size_t oldSize = hdr->size;
  secureZero(hdr, sizeof(WipingBlockHeader) + oldSize);
  std::free(hdr);
}

inline void* wipingRealloc(void* ptr, size_t newSize) {
  if (!ptr) return wipingAlloc(newSize);
  if (newSize == 0) {
    wipingFree(ptr);
    return nullptr;
  }
  auto* oldHdr = reinterpret_cast<WipingBlockHeader*>(
      static_cast<uint8_t*>(ptr) - sizeof(WipingBlockHeader));
  size_t oldSize = oldHdr->size;
  void* next = wipingAlloc(newSize);
  if (!next) return nullptr; // preserve old block on OOM per realloc semantics
  size_t copyLen = (oldSize < newSize) ? oldSize : newSize;
  if (copyLen > 0) memcpy(next, ptr, copyLen);
  wipingFree(ptr);
  return next;
}

} // namespace skey

#endif
