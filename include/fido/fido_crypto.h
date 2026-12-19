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

} // namespace fido
} // namespace skey

#endif // SKEY_FIDO_CRYPTO_H
