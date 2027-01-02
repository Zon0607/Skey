// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#ifndef SKEY_FIDO_CRYPTO_H
#define SKEY_FIDO_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "skey_core.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"

namespace skey {
namespace fido {

// ============================================================
// FIDO2 密碼學抽象層（便於未來抽換 ATECC608B / SE050 後端）
// ============================================================
struct IFidoCrypto {
  virtual ~IFidoCrypto() = default;

  virtual bool randomBytes(uint8_t* out, size_t len) = 0;
  virtual bool sha256(const uint8_t* data, size_t len, uint8_t out[32]) = 0;
  virtual bool hkdfSha256(const uint8_t* ikm, size_t ikmLen,
                          const uint8_t* info, size_t infoLen,
                          uint8_t* out, size_t outLen) = 0;
  virtual bool hmacSha256(const uint8_t* key, size_t keyLen,
                          const uint8_t* data, size_t dataLen,
                          uint8_t out[32]) = 0;
  virtual bool aes256CbcEncryptNoPad(const uint8_t key[32], const uint8_t iv[16],
                                     const uint8_t* pt, size_t len,
                                     uint8_t* ct) = 0;
  virtual bool aes256CbcDecryptNoPad(const uint8_t key[32], const uint8_t iv[16],
                                     const uint8_t* ct, size_t len,
                                     uint8_t* pt) = 0;

  virtual bool aes256GcmEncrypt(const uint8_t key[32], const uint8_t iv[12],
                                const uint8_t* aad, size_t aadLen,
                                const uint8_t* pt, size_t ptLen,
                                uint8_t* ct, uint8_t tag[16]) = 0;
  virtual bool aes256GcmDecrypt(const uint8_t key[32], const uint8_t iv[12],
                                const uint8_t* aad, size_t aadLen,
                                const uint8_t* ct, size_t ctLen,
                                const uint8_t tag[16], uint8_t* pt) = 0;

  virtual bool p256GenerateKeyPair(uint8_t privKey[32],
                                   uint8_t pubX[32], uint8_t pubY[32]) = 0;
  virtual bool p256PublicFromPrivate(const uint8_t privKey[32],
                                     uint8_t pubX[32], uint8_t pubY[32]) = 0;
  virtual bool p256EcdsaSignDer(const uint8_t privKey[32], const uint8_t hash[32],
                                uint8_t* derSig, size_t maxSigLen,
                                size_t& outSigLen) = 0;
  virtual bool p256EcdsaVerifyDer(const uint8_t pubX[32], const uint8_t pubY[32],
                                  const uint8_t hash[32],
                                  const uint8_t* derSig, size_t sigLen) = 0;
  virtual bool p256EcdhSharedSecret(const uint8_t privKey[32],
                                    const uint8_t peerX[32], const uint8_t peerY[32],
                                    uint8_t sharedX[32]) = 0;
};

// ============================================================
// ESP32-S3 硬體加速 / 主機共用 mbedTLS 2.28 實作
// ============================================================
class MbedTlsFidoCrypto : public IFidoCrypto {
public:
  using RandomFn = void (*)(uint8_t* buf, size_t len);

  explicit MbedTlsFidoCrypto(RandomFn fillRandomFn) : fillRandomFn_(fillRandomFn) {}

  bool randomBytes(uint8_t* out, size_t len) override {
    if (!fillRandomFn_ || (len > 0 && !out)) return false;
    if (len > 0) fillRandomFn_(out, len);
    return true;
  }

  bool sha256(const uint8_t* data, size_t len, uint8_t out[32]) override {
    if (!out || (len > 0 && !data)) return false;
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    static const uint8_t kEmpty = 0;
    const uint8_t* src = (len > 0) ? data : &kEmpty;
    return mbedtls_md(md, src, len, out) == 0;
  }

  bool hkdfSha256(const uint8_t* ikm, size_t ikmLen,
                  const uint8_t* info, size_t infoLen,
                  uint8_t* out, size_t outLen) override {
    return skey::hkdfSha256(ikm, ikmLen, info, infoLen, out, outLen);
  }

  bool hmacSha256(const uint8_t* key, size_t keyLen,
                  const uint8_t* data, size_t dataLen,
                  uint8_t out[32]) override {
    if (!out || (keyLen > 0 && !key) || (dataLen > 0 && !data)) return false;
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return false;
    static const uint8_t kEmpty = 0;
    return mbedtls_md_hmac(md,
                           (keyLen > 0) ? key : &kEmpty, keyLen,
                           (dataLen > 0) ? data : &kEmpty, dataLen,
                           out) == 0;
  }

  bool aes256CbcEncryptNoPad(const uint8_t key[32], const uint8_t iv[16],
                             const uint8_t* pt, size_t len,
                             uint8_t* ct) override {
    if (!key || !iv || !pt || !ct || len == 0 || (len % 16U) != 0) return false;
    uint8_t ivCopy[16];
    memcpy(ivCopy, iv, sizeof(ivCopy));
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool ok = (mbedtls_aes_setkey_enc(&aes, key, 256) == 0) &&
              (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, len, ivCopy, pt, ct) == 0);
    mbedtls_aes_free(&aes);
    skey::secureZero(ivCopy, sizeof(ivCopy));
    if (!ok) skey::secureZero(ct, len);
    return ok;
  }

  bool aes256CbcDecryptNoPad(const uint8_t key[32], const uint8_t iv[16],
                             const uint8_t* ct, size_t len,
                             uint8_t* pt) override {
    if (!key || !iv || !ct || !pt || len == 0 || (len % 16U) != 0) return false;
    uint8_t ivCopy[16];
    memcpy(ivCopy, iv, sizeof(ivCopy));
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool ok = (mbedtls_aes_setkey_dec(&aes, key, 256) == 0) &&
              (mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, len, ivCopy, ct, pt) == 0);
    mbedtls_aes_free(&aes);
    skey::secureZero(ivCopy, sizeof(ivCopy));
    if (!ok) skey::secureZero(pt, len);
    return ok;
  }

  bool aes256GcmEncrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t* aad, size_t aadLen,
                        const uint8_t* pt, size_t ptLen,
                        uint8_t* ct, uint8_t tag[16]) override {
    if (!key || !iv || !tag) return false;
    if ((aadLen > 0 && !aad) || (ptLen > 0 && (!pt || !ct))) return false;

    static const uint8_t kEmpty = 0;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
      rc = mbedtls_gcm_crypt_and_tag(
          &gcm, MBEDTLS_GCM_ENCRYPT, ptLen,
          iv, 12,
          (aadLen > 0) ? aad : &kEmpty, aadLen,
          (ptLen > 0) ? pt : &kEmpty,
          (ptLen > 0) ? ct : nullptr,
          16, tag);
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
      if (ptLen > 0) skey::secureZero(ct, ptLen);
      skey::secureZero(tag, 16);
      return false;
    }
    return true;
  }

  bool aes256GcmDecrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t* aad, size_t aadLen,
                        const uint8_t* ct, size_t ctLen,
                        const uint8_t tag[16], uint8_t* pt) override {
    if (!key || !iv || !tag) return false;
    if ((aadLen > 0 && !aad) || (ctLen > 0 && (!ct || !pt))) return false;

    static const uint8_t kEmpty = 0;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (rc == 0) {
      rc = mbedtls_gcm_auth_decrypt(
          &gcm, ctLen,
          iv, 12,
          (aadLen > 0) ? aad : &kEmpty, aadLen,
          tag, 16,
          (ctLen > 0) ? ct : &kEmpty,
          (ctLen > 0) ? pt : nullptr);
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) {
      if (ctLen > 0) skey::secureZero(pt, ctLen);
      return false;
    }
    return true;
  }

  bool p256GenerateKeyPair(uint8_t privKey[32],
                           uint8_t pubX[32], uint8_t pubY[32]) override {
    if (!privKey || !pubX || !pubY || !fillRandomFn_) return false;
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_ecp_gen_keypair(&grp, &d, &Q, mbedtlsRngAdapter, this) == 0) &&
              (mbedtls_mpi_write_binary(&d, privKey, 32) == 0) &&
              (mbedtls_mpi_write_binary(&Q.X, pubX, 32) == 0) &&
              (mbedtls_mpi_write_binary(&Q.Y, pubY, 32) == 0);

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    if (!ok) {
      skey::secureZero(privKey, 32);
      skey::secureZero(pubX, 32);
      skey::secureZero(pubY, 32);
    }
    return ok;
  }

  bool p256PublicFromPrivate(const uint8_t privKey[32],
                             uint8_t pubX[32], uint8_t pubY[32]) override {
    if (!privKey || !pubX || !pubY || !fillRandomFn_) return false;
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);

    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_mpi_read_binary(&d, privKey, 32) == 0) &&
              (mbedtls_ecp_check_privkey(&grp, &d) == 0) &&
              (mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, mbedtlsRngAdapter, this) == 0) &&
              (mbedtls_mpi_write_binary(&Q.X, pubX, 32) == 0) &&
              (mbedtls_mpi_write_binary(&Q.Y, pubY, 32) == 0);

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    if (!ok) {
      skey::secureZero(pubX, 32);
      skey::secureZero(pubY, 32);
    }
    return ok;
  }

  bool p256EcdsaSignDer(const uint8_t privKey[32], const uint8_t hash[32],
                        uint8_t* derSig, size_t maxSigLen,
                        size_t& outSigLen) override {
    outSigLen = 0;
    if (!privKey || !hash || !derSig || maxSigLen == 0 || !fillRandomFn_) return false;

    mbedtls_ecdsa_context ecdsa;
    mbedtls_ecdsa_init(&ecdsa);
    uint8_t tmpSig[MBEDTLS_ECDSA_MAX_LEN] = {0};
    size_t tmpLen = 0;

    bool ok = (mbedtls_ecp_group_load(&ecdsa.grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_mpi_read_binary(&ecdsa.d, privKey, 32) == 0) &&
              (mbedtls_ecp_check_privkey(&ecdsa.grp, &ecdsa.d) == 0) &&
              (mbedtls_ecdsa_write_signature(&ecdsa, MBEDTLS_MD_SHA256, hash, 32,
                                             tmpSig, &tmpLen,
                                             mbedtlsRngAdapter, this) == 0) &&
              (tmpLen > 0 && tmpLen <= maxSigLen);

    if (ok) {
      memcpy(derSig, tmpSig, tmpLen);
      outSigLen = tmpLen;
    }
    skey::secureZero(tmpSig, sizeof(tmpSig));
    mbedtls_ecdsa_free(&ecdsa);
    return ok;
  }

  bool p256EcdsaVerifyDer(const uint8_t pubX[32], const uint8_t pubY[32],
                          const uint8_t hash[32],
                          const uint8_t* derSig, size_t sigLen) override {
    if (!pubX || !pubY || !hash || !derSig || sigLen == 0) return false;

    uint8_t pubBuf[65];
    pubBuf[0] = 0x04;
    memcpy(pubBuf + 1, pubX, 32);
    memcpy(pubBuf + 33, pubY, 32);

    mbedtls_ecdsa_context ecdsa;
    mbedtls_ecdsa_init(&ecdsa);

    bool ok = (mbedtls_ecp_group_load(&ecdsa.grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_ecp_point_read_binary(&ecdsa.grp, &ecdsa.Q, pubBuf, sizeof(pubBuf)) == 0) &&
              (mbedtls_ecp_check_pubkey(&ecdsa.grp, &ecdsa.Q) == 0) &&
              (mbedtls_ecdsa_read_signature(&ecdsa, hash, 32, derSig, sigLen) == 0);

    mbedtls_ecdsa_free(&ecdsa);
    skey::secureZero(pubBuf, sizeof(pubBuf));
    return ok;
  }

  bool p256EcdhSharedSecret(const uint8_t privKey[32],
                            const uint8_t peerX[32], const uint8_t peerY[32],
                            uint8_t sharedX[32]) override {
    if (!privKey || !peerX || !peerY || !sharedX || !fillRandomFn_) return false;

    uint8_t peerBuf[65];
    peerBuf[0] = 0x04;
    memcpy(peerBuf + 1, peerX, 32);
    memcpy(peerBuf + 33, peerY, 32);

    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_mpi z;
    mbedtls_ecp_point Qp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Qp);

    bool ok = (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0) &&
              (mbedtls_mpi_read_binary(&d, privKey, 32) == 0) &&
              (mbedtls_ecp_check_privkey(&grp, &d) == 0) &&
              (mbedtls_ecp_point_read_binary(&grp, &Qp, peerBuf, sizeof(peerBuf)) == 0) &&
              (mbedtls_ecp_check_pubkey(&grp, &Qp) == 0) &&
              (mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, mbedtlsRngAdapter, this) == 0) &&
              (mbedtls_mpi_write_binary(&z, sharedX, 32) == 0);

    mbedtls_ecp_point_free(&Qp);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    skey::secureZero(peerBuf, sizeof(peerBuf));
    if (!ok) {
      skey::secureZero(sharedX, 32);
    }
    return ok;
  }

private:
  RandomFn fillRandomFn_ = nullptr;

  static int mbedtlsRngAdapter(void* ctx, unsigned char* out, size_t len) {
    auto* self = static_cast<MbedTlsFidoCrypto*>(ctx);
    if (!self || !self->fillRandomFn_) return -1;
    if (len > 0) self->fillRandomFn_(out, len);
    return 0;
  }
};

// ============================================================
// 開機密碼學自檢（Power-On Self-Test / Known-Answer Tests）
// ============================================================
enum class CryptoPostError : uint8_t {
  OK         = 0,
  RNG        = 1,
  SHA256     = 2,
  HMAC       = 3,
  AES_GCM    = 4,
  P256_PUB   = 5,
  P256_ECDH  = 6,
  P256_ECDSA = 7,
};

inline CryptoPostError runCryptoSelfTest(IFidoCrypto& crypto) {
  // 1. RNG 健康檢查：兩次 16B 隨機數皆不可全零且不可相同
  uint8_t r1[16] = {0}, r2[16] = {0};
  uint8_t zeros[16] = {0};
  bool rngOk = crypto.randomBytes(r1, sizeof(r1)) &&
               crypto.randomBytes(r2, sizeof(r2)) &&
               !skey::ctEqual(r1, zeros, sizeof(r1)) &&
               !skey::ctEqual(r2, zeros, sizeof(r2)) &&
               !skey::ctEqual(r1, r2, sizeof(r1));
  skey::secureZero(r1, sizeof(r1));
  skey::secureZero(r2, sizeof(r2));
  if (!rngOk) return CryptoPostError::RNG;

  // 2. SHA-256("abc") (FIPS 180-4)
  static const uint8_t kAbc[3] = {'a', 'b', 'c'};
  static const uint8_t kSha256Abc[32] = {
      0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA,
      0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
      0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C,
      0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD
  };
  uint8_t shaOut[32] = {0};
  if (!crypto.sha256(kAbc, sizeof(kAbc), shaOut) ||
      !skey::ctEqual(shaOut, kSha256Abc, sizeof(shaOut))) {
    skey::secureZero(shaOut, sizeof(shaOut));
    return CryptoPostError::SHA256;
  }

  // 3. HMAC-SHA256("Jefe", "what do ya want for nothing?") (RFC 4231 TC2)
  static const uint8_t kHmacKey[4]  = {'J', 'e', 'f', 'e'};
  static const uint8_t kHmacMsg[28] = "what do ya want for nothing";
  uint8_t fullMsg[28];
  memcpy(fullMsg, kHmacMsg, 27);
  fullMsg[27] = '?';
  static const uint8_t kHmacExp[32] = {
      0x5B, 0xDC, 0xC1, 0x46, 0xBF, 0x60, 0x75, 0x4E,
      0x6A, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xC7,
      0x5A, 0x00, 0x3F, 0x08, 0x9D, 0x27, 0x39, 0x83,
      0x9D, 0xEC, 0x58, 0xB9, 0x64, 0xEC, 0x38, 0x43
  };
  uint8_t hmacOut[32] = {0};
  bool hmacOk = crypto.hmacSha256(kHmacKey, sizeof(kHmacKey), fullMsg, sizeof(fullMsg), hmacOut) &&
                skey::ctEqual(hmacOut, kHmacExp, sizeof(hmacOut));
  skey::secureZero(hmacOut, sizeof(hmacOut));
  if (!hmacOk) {
    skey::secureZero(shaOut, sizeof(shaOut));
    return CryptoPostError::HMAC;
  }

  // 4. AES-256-GCM KAT + 竄改拒收
  static const uint8_t kGcmKey[32] = {
      0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
      0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
      0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
      0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F
  };
  static const uint8_t kGcmIv[12] = {
      0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B
  };
  static const uint8_t kGcmAad[8] = {'S', 'K', 'e', 'y', 'P', 'O', 'S', 'T'};
  static const uint8_t kGcmPt[16] = {
      0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
      0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
  };
  static const uint8_t kGcmCtExp[16] = {
      0x47, 0x03, 0xD4, 0x18, 0xC1, 0xE0, 0xC4, 0x1C,
      0x85, 0x48, 0x9D, 0x80, 0xBD, 0xE4, 0x76, 0x62
  };
  static const uint8_t kGcmTagExp[16] = {
      0xC1, 0x89, 0x58, 0x85, 0xEF, 0x87, 0xA8, 0x6E,
      0x4E, 0xB0, 0x08, 0x01, 0x14, 0xEF, 0x11, 0x48
  };
  uint8_t ct[16] = {0}, tag[16] = {0}, ptOut[16] = {0};
  bool gcmOk = crypto.aes256GcmEncrypt(kGcmKey, kGcmIv, kGcmAad, sizeof(kGcmAad),
                                       kGcmPt, sizeof(kGcmPt), ct, tag) &&
               skey::ctEqual(ct, kGcmCtExp, sizeof(ct)) &&
               skey::ctEqual(tag, kGcmTagExp, sizeof(tag)) &&
               crypto.aes256GcmDecrypt(kGcmKey, kGcmIv, kGcmAad, sizeof(kGcmAad),
                                       ct, sizeof(ct), tag, ptOut) &&
               skey::ctEqual(ptOut, kGcmPt, sizeof(ptOut));
  if (gcmOk) {
    uint8_t badTag[16];
    memcpy(badTag, tag, sizeof(badTag));
    badTag[0] ^= 0x01U;
    gcmOk = !crypto.aes256GcmDecrypt(kGcmKey, kGcmIv, kGcmAad, sizeof(kGcmAad),
                                     ct, sizeof(ct), badTag, ptOut);
  }
  skey::secureZero(ptOut, sizeof(ptOut));
  if (!gcmOk) {
    skey::secureZero(shaOut, sizeof(shaOut));
    return CryptoPostError::AES_GCM;
  }

  // 5. P-256 公鑰 KAT (d = 2 -> 2*G)
  uint8_t priv2[32] = {0};
  priv2[31] = 2;
  static const uint8_t kPub2X[32] = {
      0x7C, 0xF2, 0x7B, 0x18, 0x8D, 0x03, 0x4F, 0x7E,
      0x8A, 0x52, 0x38, 0x03, 0x04, 0xB5, 0x1A, 0xC3,
      0xC0, 0x89, 0x69, 0xE2, 0x77, 0xF2, 0x1B, 0x35,
      0xA6, 0x0B, 0x48, 0xFC, 0x47, 0x66, 0x99, 0x78
  };
  static const uint8_t kPub2Y[32] = {
      0x07, 0x77, 0x55, 0x10, 0xDB, 0x8E, 0xD0, 0x40,
      0x29, 0x3D, 0x9A, 0xC6, 0x9F, 0x74, 0x30, 0xDB,
      0xBA, 0x7D, 0xAD, 0xE6, 0x3C, 0xE9, 0x82, 0x29,
      0x9E, 0x04, 0xB7, 0x9D, 0x22, 0x78, 0x73, 0xD1
  };
  uint8_t pubX[32] = {0}, pubY[32] = {0};
  if (!crypto.p256PublicFromPrivate(priv2, pubX, pubY) ||
      !skey::ctEqual(pubX, kPub2X, sizeof(pubX)) ||
      !skey::ctEqual(pubY, kPub2Y, sizeof(pubY))) {
    skey::secureZero(priv2, sizeof(priv2));
    skey::secureZero(shaOut, sizeof(shaOut));
    return CryptoPostError::P256_PUB;
  }

  // 6. P-256 ECDH KAT (d = 2, Q = 3*G -> (6*G).x)
  static const uint8_t kPub3X[32] = {
      0x5E, 0xCB, 0xE4, 0xD1, 0xA6, 0x33, 0x0A, 0x44,
      0xC8, 0xF7, 0xEF, 0x95, 0x1D, 0x4B, 0xF1, 0x65,
      0xE6, 0xC6, 0xB7, 0x21, 0xEF, 0xAD, 0xA9, 0x85,
      0xFB, 0x41, 0x66, 0x1B, 0xC6, 0xE7, 0xFD, 0x6C
  };
  static const uint8_t kPub3Y[32] = {
      0x87, 0x34, 0x64, 0x0C, 0x49, 0x98, 0xFF, 0x7E,
      0x37, 0x4B, 0x06, 0xCE, 0x1A, 0x64, 0xA2, 0xEC,
      0xD8, 0x2A, 0xB0, 0x36, 0x38, 0x4F, 0xB8, 0x3D,
      0x9A, 0x79, 0xB1, 0x27, 0xA2, 0x7D, 0x50, 0x32
  };
  static const uint8_t kEcdhExp[32] = {
      0xB0, 0x1A, 0x17, 0x2A, 0x76, 0xA4, 0x60, 0x2C,
      0x92, 0xD3, 0x24, 0x2C, 0xB8, 0x97, 0xDD, 0xE3,
      0x02, 0x4C, 0x74, 0x0D, 0xEB, 0xB2, 0x15, 0xB4,
      0xC6, 0xB0, 0xAA, 0xE9, 0x3C, 0x22, 0x91, 0xA9
  };
  uint8_t shared[32] = {0};
  bool ecdhOk = crypto.p256EcdhSharedSecret(priv2, kPub3X, kPub3Y, shared) &&
                skey::ctEqual(shared, kEcdhExp, sizeof(shared));
  skey::secureZero(shared, sizeof(shared));
  if (!ecdhOk) {
    skey::secureZero(priv2, sizeof(priv2));
    skey::secureZero(shaOut, sizeof(shaOut));
    return CryptoPostError::P256_ECDH;
  }

  // 7. P-256 ECDSA 簽章、驗簽與竄改拒收
  uint8_t derSig[80] = {0};
  size_t sigLen = 0;
  uint8_t badHash[32];
  memcpy(badHash, shaOut, sizeof(badHash));
  badHash[0] ^= 0x01U;
  bool sigOk = crypto.p256EcdsaSignDer(priv2, shaOut, derSig, sizeof(derSig), sigLen) &&
               crypto.p256EcdsaVerifyDer(kPub2X, kPub2Y, shaOut, derSig, sigLen) &&
               !crypto.p256EcdsaVerifyDer(kPub2X, kPub2Y, badHash, derSig, sigLen);
  skey::secureZero(priv2, sizeof(priv2));
  skey::secureZero(shaOut, sizeof(shaOut));
  skey::secureZero(derSig, sizeof(derSig));
  if (!sigOk) return CryptoPostError::P256_ECDSA;

  return CryptoPostError::OK;
}

} // namespace fido
} // namespace skey

#endif // SKEY_FIDO_CRYPTO_H
