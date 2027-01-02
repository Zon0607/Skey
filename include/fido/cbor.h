// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_FIDO_CBOR_H
#define SKEY_FIDO_CBOR_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace skey {
namespace fido {

// ============================================================
// 極簡 CTAP2 Canonical CBOR 編碼器（零動態配置、確定長度）
// ============================================================
class CborWriter {
public:
  CborWriter(uint8_t* buf, size_t cap) : buf_(buf), cap_(cap) {}

  bool ok() const { return ok_; }
  size_t length() const { return pos_; }
  size_t capacity() const { return cap_; }
  const uint8_t* data() const { return buf_; }

  bool writeUint(uint64_t val) { return writeTypeAndArg(0, val); }
  bool writeNint(uint64_t magMinusOne) { return writeTypeAndArg(1, magMinusOne); }

  bool writeInt(int64_t val) {
    if (val >= 0) {
      return writeUint(static_cast<uint64_t>(val));
    }
    // 溢位安全計算 (-1 - val)，涵蓋 INT64_MIN
    return writeNint(static_cast<uint64_t>(-(val + 1)));
  }

  bool writeBytes(const uint8_t* data, size_t len) {
    if (len > 0 && !data) {
      ok_ = false;
      return false;
    }
    if (!writeTypeAndArg(2, len)) return false;
    if (len > 0 && !writeRaw(data, len)) return false;
    return true;
  }

  bool writeText(const char* str, size_t len) {
    if (len > 0 && !str) {
      ok_ = false;
      return false;
    }
    if (!writeTypeAndArg(3, len)) return false;
    if (len > 0 && !writeRaw(reinterpret_cast<const uint8_t*>(str), len)) return false;
    return true;
  }

  bool writeText(const char* str) {
    if (!str) {
      ok_ = false;
      return false;
    }
    return writeText(str, strlen(str));
  }

  bool writeArrayHeader(size_t count) { return writeTypeAndArg(4, count); }
  bool writeMapHeader(size_t count) { return writeTypeAndArg(5, count); }

  bool writeBool(bool val) { return writeByte(val ? 0xF5U : 0xF4U); }
  bool writeNull() { return writeByte(0xF6U); }

  bool writeRaw(const uint8_t* data, size_t len) {
    if (!ok_ || !buf_) {
      ok_ = false;
      return false;
    }
    if (len > cap_ - pos_) {
      ok_ = false;
      return false;
    }
    if (len > 0) {
      memcpy(buf_ + pos_, data, len);
      pos_ += len;
    }
    return true;
  }

private:
  uint8_t* buf_ = nullptr;
  size_t   cap_ = 0;
  size_t   pos_ = 0;
  bool     ok_  = true;

  bool writeByte(uint8_t b) {
    if (!ok_ || !buf_ || pos_ >= cap_) {
      ok_ = false;
      return false;
    }
    buf_[pos_++] = b;
    return true;
  }

  bool writeTypeAndArg(uint8_t major, uint64_t arg) {
    const uint8_t prefix = static_cast<uint8_t>((major & 0x07U) << 5);
    if (arg < 24ULL) {
      return writeByte(static_cast<uint8_t>(prefix | arg));
    }
    if (arg <= 0xFFULL) {
      uint8_t tmp[2] = {static_cast<uint8_t>(prefix | 24U),
                        static_cast<uint8_t>(arg)};
      return writeRaw(tmp, sizeof(tmp));
    }
    if (arg <= 0xFFFFULL) {
      uint8_t tmp[3] = {static_cast<uint8_t>(prefix | 25U),
                        static_cast<uint8_t>((arg >> 8) & 0xFFU),
                        static_cast<uint8_t>(arg & 0xFFU)};
      return writeRaw(tmp, sizeof(tmp));
    }
    if (arg <= 0xFFFFFFFFULL) {
      uint8_t tmp[5] = {static_cast<uint8_t>(prefix | 26U),
                        static_cast<uint8_t>((arg >> 24) & 0xFFU),
                        static_cast<uint8_t>((arg >> 16) & 0xFFU),
                        static_cast<uint8_t>((arg >> 8) & 0xFFU),
                        static_cast<uint8_t>(arg & 0xFFU)};
      return writeRaw(tmp, sizeof(tmp));
    }
    uint8_t tmp[9] = {static_cast<uint8_t>(prefix | 27U),
                      static_cast<uint8_t>((arg >> 56) & 0xFFU),
                      static_cast<uint8_t>((arg >> 48) & 0xFFU),
                      static_cast<uint8_t>((arg >> 40) & 0xFFU),
                      static_cast<uint8_t>((arg >> 32) & 0xFFU),
                      static_cast<uint8_t>((arg >> 24) & 0xFFU),
                      static_cast<uint8_t>((arg >> 16) & 0xFFU),
                      static_cast<uint8_t>((arg >> 8) & 0xFFU),
                      static_cast<uint8_t>(arg & 0xFFU)};
    return writeRaw(tmp, sizeof(tmp));
  }
};

// ============================================================
// 極簡 CBOR 零拷貝解析器（拒收不定長度、保留編碼與超深巢狀）
// ============================================================
class CborReader {
public:
  static constexpr int MAX_DEPTH = 8;

  CborReader(const uint8_t* buf, size_t len) : buf_(buf), len_(len) {}

  bool hasMore() const { return pos_ < len_; }
  size_t remaining() const { return (pos_ <= len_) ? (len_ - pos_) : 0; }
  size_t offset() const { return pos_; }

  bool peekMajor(uint8_t& outMajor) const {
    if (!buf_ || pos_ >= len_) return false;
    outMajor = static_cast<uint8_t>((buf_[pos_] >> 5) & 0x07U);
    return true;
  }

  bool readUint(uint64_t& outVal) {
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readHead(major, arg) || major != 0) return false;
    outVal = arg;
    return true;
  }

  bool readInt(int64_t& outVal) {
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readHead(major, arg)) return false;
    if (major == 0) {
      if (arg > 0x7FFFFFFFFFFFFFFFULL) return false;
      outVal = static_cast<int64_t>(arg);
      return true;
    }
    if (major == 1) {
      if (arg > 0x7FFFFFFFFFFFFFFFULL) return false;
      outVal = -1 - static_cast<int64_t>(arg);
      return true;
    }
    return false;
  }

  bool readBytes(const uint8_t*& outPtr, size_t& outLen) {
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readHead(major, arg) || major != 2) return false;
    if (arg > remaining()) return false;
    outPtr = buf_ + pos_;
    outLen = static_cast<size_t>(arg);
    pos_ += outLen;
    return true;
  }

  bool readText(const char*& outPtr, size_t& outLen) {
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readHead(major, arg) || major != 3) return false;
    if (arg > remaining()) return false;
    const size_t n = static_cast<size_t>(arg);
    if (!isValidUtf8(buf_ + pos_, n)) return false;
    outPtr = reinterpret_cast<const char*>(buf_ + pos_);
    outLen = n;
    pos_ += n;
    return true;
  }

  bool readBool(bool& outVal) {
    if (!buf_ || pos_ >= len_) return false;
    const uint8_t b = buf_[pos_];
    if (b == 0xF4U) {
      outVal = false;
      pos_ += 1;
      return true;
    }
    if (b == 0xF5U) {
      outVal = true;
      pos_ += 1;
      return true;
    }
    return false;
  }

  bool readArrayHeader(size_t& outCount) {
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readHead(major, arg) || major != 4) return false;
    if (arg > 1024ULL) return false;
    outCount = static_cast<size_t>(arg);
    return true;
  }

  bool readMapHeader(size_t& outCount) {
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readHead(major, arg) || major != 5) return false;
    if (arg > 1024ULL) return false;
    outCount = static_cast<size_t>(arg);
    return true;
  }

  bool skipValue(int depth = 0) {
    if (depth >= MAX_DEPTH) return false;
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readHead(major, arg)) return false;

    switch (major) {
      case 0: // uint
      case 1: // nint
        return true;

      case 2: // bstr
        if (arg > remaining()) return false;
        pos_ += static_cast<size_t>(arg);
        return true;

      case 3: // tstr
        if (arg > remaining()) return false;
        if (!isValidUtf8(buf_ + pos_, static_cast<size_t>(arg))) return false;
        pos_ += static_cast<size_t>(arg);
        return true;

      case 4: { // array
        if (arg > remaining()) return false;
        for (uint64_t i = 0; i < arg; ++i) {
          if (!skipValue(depth + 1)) return false;
        }
        return true;
      }

      case 5: { // map
        if (arg > remaining() / 2U) return false;
        for (uint64_t i = 0; i < arg; ++i) {
          if (!skipValue(depth + 1) || !skipValue(depth + 1)) return false;
        }
        return true;
      }

      case 6: // tag
        return skipValue(depth + 1);

      case 7: // simple / float（readHead 已解析附加資訊長度）
        return true;

      default:
        return false;
    }
  }

  static bool textEquals(const char* ptr, size_t len, const char* literal) {
    if (!ptr || !literal) return false;
    const size_t litLen = strlen(literal);
    return (len == litLen) && (memcmp(ptr, literal, litLen) == 0);
  }

private:
  const uint8_t* buf_ = nullptr;
  size_t         len_ = 0;
  size_t         pos_ = 0;

  static bool isValidUtf8(const uint8_t* s, size_t len) {
    if (len > 0 && !s) return false;
    size_t i = 0;
    while (i < len) {
      const uint8_t c = s[i];
      if (c < 0x80U) {
        ++i;
      } else if ((c & 0xE0U) == 0xC0U) {
        if (i + 1U >= len || c < 0xC2U || (s[i + 1U] & 0xC0U) != 0x80U) return false;
        i += 2U;
      } else if ((c & 0xF0U) == 0xE0U) {
        if (i + 2U >= len ||
            (s[i + 1U] & 0xC0U) != 0x80U ||
            (s[i + 2U] & 0xC0U) != 0x80U) return false;
        if (c == 0xE0U && s[i + 1U] < 0xA0U) return false; // overlong
        if (c == 0xEDU && s[i + 1U] >= 0xA0U) return false; // UTF-16 surrogate
        i += 3U;
      } else if ((c & 0xF8U) == 0xF0U) {
        if (i + 3U >= len ||
            (s[i + 1U] & 0xC0U) != 0x80U ||
            (s[i + 2U] & 0xC0U) != 0x80U ||
            (s[i + 3U] & 0xC0U) != 0x80U) return false;
        if (c == 0xF0U && s[i + 1U] < 0x90U) return false; // overlong
        if (c > 0xF4U || (c == 0xF4U && s[i + 1U] >= 0x90U)) return false; // > U+10FFFF
        i += 4U;
      } else {
        return false;
      }
    }
    return true;
  }

  bool readHead(uint8_t& outMajor, uint64_t& outArg) {
    if (!buf_ || pos_ >= len_) return false;
    const uint8_t ib = buf_[pos_++];
    const uint8_t major = static_cast<uint8_t>((ib >> 5) & 0x07U);
    const uint8_t ai = static_cast<uint8_t>(ib & 0x1FU);

    if (ai >= 28U) return false; // 拒絕保留編碼 (28..30) 與不定長度 (31)

    uint64_t val = 0;
    if (ai < 24U) {
      val = ai;
    } else if (ai == 24U) {
      if (remaining() < 1U) return false;
      val = buf_[pos_++];
      if ((major == 7U) ? (val < 32U) : (val < 24U)) return false;
    } else if (ai == 25U) {
      if (remaining() < 2U) return false;
      val = (static_cast<uint64_t>(buf_[pos_]) << 8) |
            static_cast<uint64_t>(buf_[pos_ + 1]);
      pos_ += 2;
      if (major != 7U && val < 0x100ULL) return false;
    } else if (ai == 26U) {
      if (remaining() < 4U) return false;
      val = (static_cast<uint64_t>(buf_[pos_]) << 24) |
            (static_cast<uint64_t>(buf_[pos_ + 1]) << 16) |
            (static_cast<uint64_t>(buf_[pos_ + 2]) << 8) |
            static_cast<uint64_t>(buf_[pos_ + 3]);
      pos_ += 4;
      if (major != 7U && val < 0x10000ULL) return false;
    } else { // ai == 27
      if (remaining() < 8U) return false;
      for (int i = 0; i < 8; ++i) {
        val = (val << 8) | static_cast<uint64_t>(buf_[pos_++]);
      }
      if (major != 7U && val < 0x100000000ULL) return false;
    }

    outMajor = major;
    outArg = val;
    return true;
  }
};

} // namespace fido
} // namespace skey

#endif // SKEY_FIDO_CBOR_H
