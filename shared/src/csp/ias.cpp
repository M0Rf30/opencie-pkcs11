// SPDX-FileCopyrightText: 2026 Gianluca Boiano
// SPDX-License-Identifier: LGPL-3.0-or-later
#include "csp/ias.h"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <algorithm>
#include <initializer_list>
#include <memory>
#include <set>

#include "crypto/aes.h"
#include "crypto/asn_parser.h"
#include "crypto/des3.h"
#include "crypto/mac.h"
#include "crypto/rsa.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "csp/csca_certs.h"
#include "logger/logger.h"
#include "util/cache_lib.h"
#include "util/module_info.h"

#define CIE_KEY_DH_ID 0x81
#define CIE_KEY_ExtAuth_ID 0x84
#define CIE_PIN_ID 0x81
#define CIE_PUK_ID 0x82
#define CIE_KEY_Sign_ID 0x81

#include <cstdlib>
#ifndef _WIN32
#include <unistd.h>
#endif

extern CLog Log;
using namespace CieIDLogger;

extern CModuleInfo moduleInfo;
extern ByteArray SkipZero(ByteArray &ba);

void GetPublicKeyFromCert(const uint8_t *certDer, size_t certLen,
                          ByteDynArray &pubKeyOut, ByteDynArray &issuerOut,
                          ByteDynArray &serialOut);

void showUI(const char *szPAN);
void notifyCardNotRegistered(const char *szPAN);

namespace {

// Everything parsed out of a card response is attacker-controlled: the parser
// may return an empty or shallower tree than the protocol promises. These
// accessors turn a missing node into a logged_error instead of UB.
CASNTag &asnChild(CASNTag &tag, size_t idx) {
  if (idx >= tag.tags.size())
    throw logged_error("ASN.1 structure verification error");
  return *tag.tags[idx];
}

CASNTag &asnRoot(CASNParser &parser) {
  if (parser.tags.empty())
    throw logged_error("ASN.1 structure verification error: empty response");
  return *parser.tags[0];
}

// Equivalent of parser.tags[p0]->tags[p1]->...: the first index selects the
// top-level node, every following one descends into its children.
CASNTag &asnPath(CASNParser &parser, std::initializer_list<size_t> path) {
  auto it = path.begin();
  if (it == path.end() || *it >= parser.tags.size())
    throw logged_error("ASN.1 structure verification error: empty response");
  CASNTag *cur = parser.tags[*it].get();
  for (++it; it != path.end(); ++it) cur = &asnChild(*cur, *it);
  return *cur;
}

CASNTag &asnRequireTag(CASNTagArray &tags, DWORD id) {
  auto it = std::find_if(tags.begin(), tags.end(),
                         [id](const auto &tag) { return tag->tagInt() == id; });
  if (it == tags.end())
    throw logged_error(
        stdPrintf("ASN.1 structure verification error: tag %lX missing",
                  static_cast<unsigned long>(id)));
  return **it;
}

// Strips leading zero bytes (DER sign padding) from an unsigned big-endian
// integer; an empty or all-zero value is rejected.
ByteArray asnUnsignedInt(const ByteArray &content) {
  size_t skip = 0;
  while (skip < content.size() && content.data()[skip] == 0) ++skip;
  if (skip == content.size())
    throw logged_error("ASN.1 structure verification error: empty integer");
  return content.mid(skip);
}

// Content of a BIT STRING holding a DER structure: drop the unused-bits byte.
ByteArray asnBitStringContent(const ByteArray &content) {
  if (content.isEmpty())
    throw logged_error("ASN.1 structure verification error: empty bit string");
  return content[0] == 0 ? content.mid(1) : content;
}

// Single-byte DG number out of a SOD DataGroupHash INTEGER.
uint8_t asnDgNumber(const ByteArray &content) {
  if (content.size() == 2 && content.data()[0] == 0) return content.data()[1];
  if (content.size() != 1)
    throw logged_error("ASN.1 structure verification error: bad DG number");
  return content.data()[0];
}

// READ BINARY carries the file offset in P1-P2, so nothing beyond 16 bits can
// be addressed; a longer "file" can only be a card that never signals EOF.
constexpr size_t kMaxFileSize = 0x10000;

// A GET RESPONSE chain longer than this (each round trip returns at most 256
// bytes) is a card that keeps announcing more data without ever finishing.
constexpr size_t kMaxGetResponseRounds = 64;

// Guards the read loops below against a card that answers 9000 without
// advancing the file (empty chunk) or without ever reaching EOF.
void checkReadProgress(const char *who, size_t offset, size_t chunkSize) {
  if (chunkSize == 0)
    throw logged_error(stdPrintf(
        "%s - card returned no data with 9000 at offset %zu", who, offset));
  if (offset + chunkSize > kMaxFileSize)
    throw logged_error(
        stdPrintf("%s - file exceeds the %zu byte limit", who, kMaxFileSize));
}

struct BnDeleter {
  void operator()(BIGNUM *b) const { BN_clear_free(b); }
};
using Bn = std::unique_ptr<BIGNUM, BnDeleter>;

struct BnCtxDeleter {
  void operator()(BN_CTX *c) const { BN_CTX_free(c); }
};
using BnCtx = std::unique_ptr<BN_CTX, BnCtxDeleter>;

Bn bnNew() {
  Bn b(BN_new());
  if (!b) throw logged_error("BN_new failed");
  return b;
}

BnCtx bnCtxNew() {
  BnCtx c(BN_CTX_new());
  if (!c) throw logged_error("BN_CTX_new failed");
  return c;
}

Bn bnFromBytes(const ByteArray &in) {
  Bn b(BN_bin2bn(in.data(), static_cast<int>(in.size()), nullptr));
  if (!b) throw logged_error("BN_bin2bn failed");
  return b;
}

// Size window for the card-supplied Diffie-Hellman group. The widest group
// the supported cards are expected to use is a 2048-bit prime; the floor is
// the smallest standardised MODP group (1024-bit prime, 160-bit order). The
// bounds also cap the cost of the modular exponentiations a hostile card can
// make the host perform.
constexpr int kMinDhPrimeBits = 1024;
constexpr int kMaxDhPrimeBits = 4096;
constexpr int kMinDhOrderBits = 160;
constexpr size_t kMaxDhFieldBytes = kMaxDhPrimeBits / 8 + 1;

// Same idea for the card's RSA key used by DAPP: a modulus in the usual RSA
// range and a short public exponent.
constexpr int kMinDappModulusBits = 1024;
constexpr int kMaxDappModulusBits = 4096;
constexpr size_t kMaxDappExponentBytes = 8;

// Validates the DH domain parameters the card announced. The parameters are
// not authenticated (there is no trust anchor for them on the card), so this
// only rejects values that are malformed or cannot form a prime-order-subgroup
// group: bounded sizes, odd p and q, 1 < g < p-1, q | p-1 and g^q == 1 mod p.
void validateDhParams(const ByteArray &gBa, const ByteArray &pBa,
                      const ByteArray &qBa) {
  if (gBa.isEmpty() || pBa.isEmpty() || qBa.isEmpty())
    throw logged_error("DH parameters missing");
  if (gBa.size() > kMaxDhFieldBytes || pBa.size() > kMaxDhFieldBytes ||
      qBa.size() > kMaxDhFieldBytes)
    throw logged_error("DH parameters too large");

  Bn g = bnFromBytes(gBa), p = bnFromBytes(pBa), q = bnFromBytes(qBa);
  int pBits = BN_num_bits(p.get());
  if (pBits < kMinDhPrimeBits || pBits > kMaxDhPrimeBits)
    throw logged_error(stdPrintf("DH prime size %d bits not supported", pBits));
  if (BN_num_bits(q.get()) < kMinDhOrderBits || BN_num_bits(q.get()) >= pBits)
    throw logged_error("DH subgroup order size not supported");
  if (!BN_is_odd(p.get()) || !BN_is_odd(q.get()))
    throw logged_error("DH prime or order is even");

  BnCtx ctx = bnCtxNew();
  Bn pm1 = bnNew(), rem = bnNew(), gq = bnNew();
  if (!BN_sub(pm1.get(), p.get(), BN_value_one()))
    throw logged_error("BN_sub failed");
  if (BN_cmp(g.get(), BN_value_one()) <= 0 || BN_cmp(g.get(), pm1.get()) >= 0)
    throw logged_error("DH generator out of range");
  if (!BN_nnmod(rem.get(), pm1.get(), q.get(), ctx.get()))
    throw logged_error("BN_nnmod failed");
  if (!BN_is_zero(rem.get()))
    throw logged_error("DH subgroup order does not divide p-1");
  if (!BN_mod_exp(gq.get(), g.get(), q.get(), p.get(), ctx.get()))
    throw logged_error("BN_mod_exp failed");
  if (!BN_is_one(gq.get()))
    throw logged_error("DH generator is not in the order-q subgroup");
}

// Validates the ICC's DH public value: 1 < y < p-1 and, since the order q of
// the subgroup is known, y^q == 1 mod p. Rejects the trivial and small-order
// values an attacker could use to force the shared secret into a tiny set.
void validateDhPublicKey(const ByteArray &yBa, const ByteArray &pBa,
                         const ByteArray &qBa) {
  if (yBa.isEmpty() || yBa.size() > pBa.size() + 1)
    throw logged_error("DH public key has an invalid size");
  Bn y = bnFromBytes(yBa), p = bnFromBytes(pBa), q = bnFromBytes(qBa);
  Bn pm1 = bnNew(), yq = bnNew();
  BnCtx ctx = bnCtxNew();
  if (!BN_sub(pm1.get(), p.get(), BN_value_one()))
    throw logged_error("BN_sub failed");
  if (BN_cmp(y.get(), BN_value_one()) <= 0 || BN_cmp(y.get(), pm1.get()) >= 0)
    throw logged_error("DH public key out of range");
  if (!BN_mod_exp(yq.get(), y.get(), q.get(), p.get(), ctx.get()))
    throw logged_error("BN_mod_exp failed");
  if (!BN_is_one(yq.get()))
    throw logged_error("DH public key is not in the order-q subgroup");
}

// Length-checked comparison whose running time does not depend on where the
// first differing byte is. Used for MACs and authentication hashes.
bool ctEqual(const ByteArray &a, const ByteArray &b) {
  return a.size() == b.size() &&
         CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

// Big-endian encoding of a non-negative BIGNUM, left-padded to `len` bytes.
ByteDynArray bnToBytes(const BIGNUM *bn, size_t len) {
  ByteDynArray out(len);
  if (BN_bn2binpad(bn, out.data(), static_cast<int>(len)) < 0)
    throw logged_error("BN_bn2binpad failed");
  return out;
}

// out = base^exp mod p with a fixed-window, constant-time exponentiation. The
// exponent is the ephemeral DH private key: the generic BN_mod_exp takes the
// variable-time sliding-window path unless the exponent carries
// BN_FLG_CONSTTIME, so call the constant-time routine directly. p must be odd
// and base reduced below p, both guaranteed by validateDh*().
ByteDynArray dhModExp(const BIGNUM *base, const BIGNUM *exp, const BIGNUM *p,
                      BN_CTX *ctx) {
  Bn r = bnNew();
  if (!BN_mod_exp_mont_consttime(r.get(), base, exp, p, ctx, nullptr))
    throw logged_error("BN_mod_exp_mont_consttime failed");
  return bnToBytes(r.get(), static_cast<size_t>(BN_num_bytes(p)));
}

ByteArray stripLeadingZeros(const ByteArray &v) {
  size_t skip = 0;
  while (skip < v.size() && v.data()[skip] == 0) ++skip;
  return v.mid(skip);
}

// SignerInfo.sid (IssuerAndSerialNumber) names the certificate the SOD
// signature has to verify against. The certificate that is actually used is
// the one embedded in the SOD, so the two must agree: otherwise the signature
// is checked against a key the SignerInfo never referred to.
void requireSignerIdentity(const ByteArray &sod, const CASNTag &sidIssuer,
                           const CASNTag &sidSerial,
                           const ByteArray &certIssuerDer,
                           const ByteArray &certSerial) {
  ByteArray sidIssuerDer =
      sod.mid(sidIssuer.startPos, sidIssuer.endPos - sidIssuer.startPos);
  if (certIssuerDer.isEmpty() || sidIssuerDer != certIssuerDer)
    throw logged_error(
        "SOD signer issuer does not match the signer certificate");
  if (stripLeadingZeros(sidSerial.content) != stripLeadingZeros(certSerial))
    throw logged_error(
        "SOD signer serial does not match the signer certificate");
}

// Bounds the DAPP RSA public key read from the card.
void validateDappKey(const ByteArray &module, const ByteArray &exponent) {
  Bn n = bnFromBytes(module);
  int bits = BN_num_bits(n.get());
  if (bits < kMinDappModulusBits || bits > kMaxDappModulusBits ||
      !BN_is_odd(n.get()))
    throw logged_error("DAPP public key modulus not acceptable");
  if (exponent.size() > kMaxDappExponentBytes)
    throw logged_error("DAPP public key exponent too large");
  Bn e = bnFromBytes(exponent);
  if (!BN_is_odd(e.get()) || BN_cmp(e.get(), BN_value_one()) <= 0 ||
      BN_cmp(e.get(), n.get()) >= 0)
    throw logged_error("DAPP public key exponent not acceptable");
}

}  // namespace

IAS::IAS(CToken::TokenTransmitCallback transmit, ByteArray ATR)
    : attemptsRemaining(0) {
  Callback = nullptr;
  CallbackData = nullptr;

  this->ATR = ByteDynArray(ATR);
  uint8_t gemaltoAID[] = {0xA0, 0x00, 0x00, 0x00, 0x30, 0x80, 0x00,
                          0x00, 0x00, 0x09, 0x81, 0x60, 0x01};
  IAS_AID = ByteDynArray(VarToByteArray(gemaltoAID));

  uint8_t AID[] = {0xA0, 0x00, 0x00, 0x00, 0x00, 0x39};
  CIE_AID = ByteDynArray(VarToByteArray(AID));

  ActiveSM = false;
  ActiveDF = CIE_DF::Root;

  token.setTransmitCallback(transmit, nullptr);
}

IAS::~IAS() {
  // Zero all key material so it does not linger in freed heap memory.
  if (!CardEncKey.isEmpty())
    OPENSSL_cleanse(CardEncKey.data(), CardEncKey.size());
  if (!CardEncIv.isEmpty()) OPENSSL_cleanse(CardEncIv.data(), CardEncIv.size());
  if (!sessENC.isEmpty()) OPENSSL_cleanse(sessENC.data(), sessENC.size());
  if (!sessMAC.isEmpty()) OPENSSL_cleanse(sessMAC.data(), sessMAC.size());
  if (!sessSSC.isEmpty()) OPENSSL_cleanse(sessSSC.data(), sessSSC.size());
}

uint8_t defModule[] = {
    0xba, 0x28, 0x37, 0xab, 0x4c, 0x6b, 0xb8, 0x27, 0x57, 0x7b, 0xff, 0x4e,
    0xb7, 0xb1, 0xe4, 0x9c, 0xdd, 0xe0, 0xf1, 0x66, 0x14, 0xd1, 0xef, 0x24,
    0xc1, 0xb7, 0x5c, 0xf7, 0x0f, 0xb1, 0x2c, 0xd1, 0x8f, 0x4d, 0x14, 0xe2,
    0x81, 0x4b, 0xa4, 0x87, 0x7e, 0xa8, 0x00, 0xe1, 0x75, 0x90, 0x60, 0x76,
    0xb5, 0x62, 0xba, 0x53, 0x59, 0x73, 0xc5, 0xd8, 0xb3, 0x78, 0x05, 0x1d,
    0x8a, 0xfc, 0x74, 0x07, 0xa1, 0xd9, 0x19, 0x52, 0x9e, 0x03, 0xc1, 0x06,
    0xcd, 0xa1, 0x8d, 0x69, 0x9a, 0xfb, 0x0d, 0x8a, 0xb4, 0xfd, 0xdd, 0x9d,
    0xc7, 0x19, 0x15, 0x9a, 0x50, 0xde, 0x94, 0x68, 0xf0, 0x2a, 0xb1, 0x03,
    0xe2, 0x82, 0xa5, 0x0e, 0x71, 0x6e, 0xc2, 0x3c, 0xda, 0x5b, 0xfc, 0x4a,
    0x23, 0x2b, 0x09, 0xa4, 0xb2, 0xc7, 0x07, 0x45, 0x93, 0x95, 0x49, 0x09,
    0x9b, 0x44, 0x83, 0xcb, 0xae, 0x62, 0xd0, 0x09, 0x96, 0x74, 0xdb, 0xf6,
    0xf3, 0x9b, 0x72, 0x23, 0xa9, 0x9d, 0x88, 0xe3, 0x3f, 0x1a, 0x0c, 0xde,
    0xde, 0xeb, 0xbd, 0xc3, 0x55, 0x17, 0xab, 0xe9, 0x88, 0x0a, 0xab, 0x24,
    0x0e, 0x1e, 0xa1, 0x66, 0x28, 0x3a, 0x27, 0x4a, 0x9a, 0xd9, 0x3b, 0x4b,
    0x1d, 0x19, 0xf3, 0x67, 0x9f, 0x3e, 0x8b, 0x5f, 0xf6, 0xa1, 0xe0, 0xed,
    0x73, 0x6e, 0x84, 0xd5, 0xab, 0xe0, 0x3c, 0x59, 0xe7, 0x34, 0x6b, 0x42,
    0x18, 0x75, 0x5d, 0x75, 0x36, 0x6c, 0xbf, 0x41, 0x36, 0xf0, 0xa2, 0x6c,
    0x3d, 0xc7, 0x0a, 0x69, 0xab, 0xaa, 0xf6, 0x6e, 0x13, 0xa1, 0xb2, 0xfa,
    0xad, 0x05, 0x2c, 0xa6, 0xec, 0x9c, 0x51, 0xe2, 0xae, 0xd1, 0x4d, 0x16,
    0xe0, 0x90, 0x25, 0x4d, 0xc3, 0xf6, 0x4e, 0xa2, 0xbd, 0x8a, 0x83, 0x6b,
    0xba, 0x99, 0xde, 0xfa, 0xcb, 0xa3, 0xa6, 0x13, 0xae, 0xed, 0xd9, 0x3a,
    0x96, 0x15, 0x27, 0x3d};
uint8_t defPrivExp[] = {
    0x47, 0x16, 0xc2, 0xa3, 0x8c, 0xcc, 0x7a, 0x07, 0xb4, 0x15, 0xeb, 0x1a,
    0x61, 0x75, 0xf2, 0xaa, 0xa0, 0xe4, 0x9c, 0xea, 0xf1, 0xba, 0x75, 0xcb,
    0xa0, 0x9a, 0x68, 0x4b, 0x04, 0xd8, 0x11, 0x18, 0x79, 0xd3, 0xe2, 0xcc,
    0xd8, 0xb9, 0x4d, 0x3c, 0x5c, 0xf6, 0xc5, 0x57, 0x53, 0xf0, 0xed, 0x95,
    0x87, 0x91, 0x0b, 0x3c, 0x77, 0x25, 0x8a, 0x01, 0x46, 0x0f, 0xe8, 0x4c,
    0x2e, 0xde, 0x57, 0x64, 0xee, 0xbe, 0x9c, 0x37, 0xfb, 0x95, 0xcd, 0x69,
    0xce, 0xaf, 0x09, 0xf4, 0xb1, 0x35, 0x7c, 0x27, 0x63, 0x14, 0xab, 0x43,
    0xec, 0x5b, 0x3c, 0xef, 0xb0, 0x40, 0x3f, 0x86, 0x8f, 0x68, 0x8e, 0x2e,
    0xc0, 0x9a, 0x49, 0x73, 0xe9, 0x87, 0x75, 0x6f, 0x8d, 0xa7, 0xa1, 0x01,
    0xa2, 0xca, 0x75, 0xa5, 0x4a, 0x8c, 0x4c, 0xcf, 0x9a, 0x1b, 0x61, 0x47,
    0xe4, 0xde, 0x56, 0x42, 0x3a, 0xf7, 0x0b, 0x20, 0x67, 0x17, 0x9c, 0x5e,
    0xeb, 0x64, 0x68, 0x67, 0x86, 0x34, 0x78, 0xd7, 0x52, 0xc7, 0xf4, 0x12,
    0xdb, 0x27, 0x75, 0x41, 0x57, 0x5a, 0xa0, 0x61, 0x9d, 0x30, 0xbc, 0xcc,
    0x8d, 0x87, 0xe6, 0x17, 0x0b, 0x33, 0x43, 0x9a, 0x2c, 0x93, 0xf2, 0xd9,
    0x7e, 0x18, 0xc0, 0xa8, 0x23, 0x43, 0xa6, 0x01, 0x2a, 0x5b, 0xb1, 0x82,
    0x28, 0x08, 0xf0, 0x1b, 0x5c, 0xfd, 0x85, 0x67, 0x3a, 0xc0, 0x96, 0x4c,
    0x5f, 0x3c, 0xfd, 0x2d, 0xaf, 0x81, 0x42, 0x35, 0x97, 0x64, 0xa9, 0xad,
    0xb9, 0xe3, 0xf7, 0x6d, 0xb6, 0x13, 0x46, 0x1c, 0x1b, 0xc9, 0x13, 0xdc,
    0x9a, 0xc0, 0xab, 0x50, 0xd3, 0x65, 0xf7, 0x7c, 0xb9, 0x31, 0x94, 0xc9,
    0x8a, 0xa9, 0x66, 0xd8, 0x9c, 0xdd, 0x55, 0x51, 0x25, 0xa5, 0xe5, 0x9e,
    0xcf, 0x4f, 0xa3, 0xf0, 0xc3, 0xfd, 0x61, 0x0c, 0xd3, 0xd0, 0x56, 0x43,
    0x93, 0x38, 0xfd, 0x81};
uint8_t defPubExp[] = {0x00, 0x01, 0x00, 0x01};

void IAS::ReadSOD(ByteDynArray &data) { readfile(0x1006, data); }
void IAS::ReadDH(ByteDynArray &data) { readfile(0xd004, data); }
void IAS::ReadCertCIE(ByteDynArray &data) { readfile(0x1003, data); }
void IAS::ReadServiziPubKey(ByteDynArray &data) { readfile(0x1005, data); }
void IAS::ReadSerialeCIE(ByteDynArray &data) { readfile(0x1002, data); }
void IAS::ReadIdServizi(ByteDynArray &data) { readfile(0x1001, data); }

void IAS::ReadDG1(ByteDynArray &data) { readDGbySFI(1, data); }

void IAS::ReadDG2(ByteDynArray &data) { readDGbySFI(2, data); }

uint16_t IAS::dgFidForSfi(uint8_t sfi) {
  // ICAO 9303 LDS1: DG n has SFI n (1..31) and FID 0x0100 + n.
  return static_cast<uint16_t>(0x0100 + sfi);
}

void IAS::readDGbySFI(uint8_t sfi, ByteDynArray &content) {
  const int family = static_cast<int>(type);
  // Select the ICAO eMRTD application (AID A0 00 00 02 47 10 01).
  // Must be sent as a plain (non-SM) APDU: the SM session is bound to the
  // IAS/CIE AID; selecting a new AID via SM would corrupt the session.
  ByteDynArray resp;
  uint8_t selecteMRTD[] = {0x00, 0xa4, 0x04, 0x0c};
  uint8_t eMRTD_AID[] = {0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};
  StatusWord sw;
  if ((sw = SendAPDU(VarToByteArray(selecteMRTD), VarToByteArray(eMRTD_AID),
                     resp)) != 0x9000) {
    if (sw == 0x6a82)
      LOG_ERROR(
          "readDGbySFI - eMRTD application not found on this card "
          "(SELECT eMRTD AID sw=%04x, CIE type family %d)",
          static_cast<unsigned>(sw), family);
    else
      LOG_ERROR(
          "readDGbySFI - SELECT eMRTD AID failed sw=%04x (type family %d)",
          static_cast<unsigned>(sw), family);
    throw scard_error(sw);
  }

  // READ BINARY using Short File Identifier: P1 = 0x80 | SFI, P2 = offset
  // First read: get the first 6 bytes to determine total length from TLV header
  uint8_t chunk = 6;
  uint8_t readSFI[] = {0x00, 0xb0, static_cast<uint8_t>(0x80 | sfi), 0x00};
  sw = SendAPDU_SM(VarToByteArray(readSFI), ByteArray(), resp, &chunk);
  if (sw == 0x6a82 || sw == 0x6a86 || sw == 0x6981) {
    // The card does not accept the SFI addressing (file not found / no
    // current EF / incorrect parameters): select the EF by FID under the
    // eMRTD applet via SM and read it by offset instead.
    // Sequence: SM 00 A4 02 04 <FID>, then SM 00 B0 <off hi> <off lo> Le.
    LOG_INFO(
        "readDGbySFI - READ BINARY SFI %u returned sw=%04x (type family %d); "
        "falling back to SELECT FID %04x",
        static_cast<unsigned>(sfi), static_cast<unsigned>(sw), family,
        static_cast<unsigned>(dgFidForSfi(sfi)));
    try {
      readfile_SM(dgFidForSfi(sfi), content);
    } catch (const scard_error &e) {
      LOG_ERROR("readDGbySFI - FID %04x fallback failed sw=%04x",
                static_cast<unsigned>(dgFidForSfi(sfi)),
                static_cast<unsigned>(e.sw));
      throw;
    }
    return;
  }
  if (sw != 0x9000) {
    LOG_ERROR(
        "readDGbySFI - READ BINARY SFI %u failed sw=%04x (type family %d)",
        static_cast<unsigned>(sfi), static_cast<unsigned>(sw), family);
    throw scard_error(sw);
  }
  content.append(resp);

  // Parse BER-TLV length to determine total file size. Only the definite
  // forms an eMRTD data group uses are accepted (short, 81 xx, 82 xx xx);
  // anything else, or a header the first read did not cover, is an error
  // rather than an implicitly empty file.
  size_t totalLen = 0;
  size_t headerLen = 0;
  if (content.size() < 2)
    throw logged_error("readDGbySFI - response too short for a TLV header");
  {
    const size_t idx = 1;  // skip tag byte
    if (content[idx] <= 0x7f) {
      totalLen = content[idx];
      headerLen = idx + 1;
    } else if (content[idx] == 0x81 || content[idx] == 0x82) {
      const size_t llen = content[idx] & 0x0f;
      if (content.size() < idx + 1 + llen)
        throw logged_error("readDGbySFI - truncated TLV length");
      totalLen = 0;
      for (size_t i = 0; i < llen; ++i)
        totalLen = (totalLen << 8) | content[idx + 1 + i];
      headerLen = idx + 1 + llen;
    } else {
      throw logged_error(
          stdPrintf("readDGbySFI - unsupported TLV length form %02X",
                    static_cast<unsigned>(content[idx])));
    }
  }
  size_t fileSize = headerLen + totalLen;
  if (fileSize > kMaxFileSize)
    throw logged_error(
        stdPrintf("readDGbySFI - DG %u declares %zu bytes, above the %zu limit",
                  static_cast<unsigned>(sfi), fileSize, kMaxFileSize));
  if (content.size() > fileSize)
    throw logged_error(
        stdPrintf("readDGbySFI - DG %u returned %zu bytes, more than the "
                  "%zu it declares",
                  static_cast<unsigned>(sfi), content.size(), fileSize));

  // Read remaining bytes in chunks using absolute offset (P1=0, P2=offset).
  // 224 bytes fits within the SM APDU overhead budget for all CIE variants;
  // the 6C retry loop below handles cards that return fewer bytes.
  //
  // Why not the theoretical short-APDU max (Le = 0xE7/231 or 0xFF/255)?
  // The *plaintext* Le only bounds part of the wire response: under SM
  // the card must also fit the DO'87 (encrypted data, ISO-padded to an
  // 8-byte DES block: up to +8 bytes) or DO'85 wrapper, the DO'99 status
  // word DO (+4 bytes) and the DO'8E MAC DO (+10 bytes), plus their own
  // ASN.1 tag/length bytes (~4-6 bytes), inside the same short-APDU
  // 256-byte response buffer most CIE profiles (Gemalto/NXP/STM/STM2/
  // STM3/Actalis/Bit4id -- see CIE_Type) still use. 224 + 8 (padding) +
  // ~18 (SM envelope overhead) sits safely under that 256-byte ceiling;
  // 231 or 255 would not, and overflowing it looks exactly like the
  // RF-link-drop symptom this file's card_link_error handling exists
  // for (short/garbled SM response) -- except reproducible on every
  // read, on every reader, not just contactless. Raising this value (or
  // switching to extended-length APDUs, which the CIE protocol does
  // support and would cut the ~60-round-trip DG2 read to 1-2) needs a
  // hardware pass across the card-type matrix above and both PC/SC and
  // Android NFC (IsoDep.transceive() has its own vendor-dependent max
  // transceive size) transports before it can be safely changed here.
  size_t cnt = content.size();
  chunk = 224;
  while (cnt < fileSize) {
    ByteDynArray chn;
    uint8_t remaining =
        static_cast<uint8_t>(std::min<size_t>(chunk, fileSize - cnt));
    uint8_t readFile[] = {0x00, 0xb0, static_cast<uint8_t>((cnt >> 8) & 0xff),
                          static_cast<uint8_t>(cnt & 0xff)};
    sw = SendAPDU_SM(VarToByteArray(readFile), ByteArray(), chn, &remaining);
    if ((sw >> 8) == 0x6c) {
      uint8_t le = sw & 0xff;
      sw = SendAPDU_SM(VarToByteArray(readFile), ByteArray(), chn, &le);
    }
    if (sw == 0x9000) {
      checkReadProgress("readDGbySFI", cnt, chn.size());
      content.append(chn);
      cnt = content.size();
    } else {
      if (sw == 0x6282)
        content.append(chn);
      else if (sw != 0x6b00) {
        LOG_ERROR("readDGbySFI - READ BINARY offset %u failed sw=%04x",
                  static_cast<unsigned>(cnt), static_cast<unsigned>(sw));
        throw scard_error(sw);
      }
      break;
    }
  }
  if (content.size() != fileSize)
    throw logged_error(
        stdPrintf("readDGbySFI - DG %u ended at %zu of %zu declared bytes",
                  static_cast<unsigned>(sfi), content.size(), fileSize));
}

void IAS::Sign(const ByteArray &data, ByteDynArray &signedData) {
  ByteDynArray resp;
  uint8_t SetKey[] = {0x00, 0x22, 0x41, 0xA4};
  uint8_t val02 = 2;
  uint8_t keyId = CIE_KEY_Sign_ID;
  StatusWord sw;
  ByteArray val02Ba = VarToByteArray(val02);
  ByteArray keyIdBa = VarToByteArray(keyId);
  if ((sw = SendAPDU_SM(VarToByteArray(SetKey),
                        ASN1Tag(0x80, val02Ba).append(ASN1Tag(0x84, keyIdBa)),
                        resp)) != 0x9000)
    throw scard_error(sw);

  uint8_t Sign[] = {0x00, 0x88, 0x00, 0x00};
  if ((sw = SendAPDU_SM(VarToByteArray(Sign), data, signedData)) != 0x9000)
    throw scard_error(sw);
}

// A link drop while VERIFY is in flight is not retryable: the card may have
// counted a wrong PIN/PUK whose answer never reached us, so resending it
// automatically could consume a second attempt.
[[noreturn]] static void rethrowAsNonRetryable(const card_link_error &e) {
  throw card_link_error(
      std::string("link lost during PIN/PUK verification: ") + e.what(),
      /*retryable=*/false);
}

StatusWord IAS::VerifyPUK(const ByteArray &PIN) {
  ByteDynArray resp;
  uint8_t verifyPIN[] = {0x00, 0x20, 0x00, CIE_PUK_ID};
  try {
    return SendAPDU_SM(VarToByteArray(verifyPIN), PIN, resp);
  } catch (const card_link_error &e) {
    rethrowAsNonRetryable(e);
  }
}

StatusWord IAS::VerifyPIN(const ByteArray &PIN) {
  ByteDynArray resp;
  uint8_t verifyPIN[] = {0x00, 0x20, 0x00, CIE_PIN_ID};
  try {
    return SendAPDU_SM(VarToByteArray(verifyPIN), PIN, resp);
  } catch (const card_link_error &e) {
    rethrowAsNonRetryable(e);
  }
}

StatusWord IAS::UnblockPIN() {
  ByteDynArray resp;
  uint8_t UnblockPIN[] = {0x00, 0x2C, 0x03, CIE_PIN_ID};
  return SendAPDU_SM(VarToByteArray(UnblockPIN), ByteArray(), resp);
}

StatusWord IAS::ChangePIN(const ByteArray &oldPIN, const ByteArray &newPIN) {
  ByteDynArray resp;
  ByteDynArray data(oldPIN);
  data.append(newPIN);
  uint8_t ChangePIN[] = {0x00, 0x24, 0x00, CIE_PIN_ID};
  return SendAPDU_SM(VarToByteArray(ChangePIN), data, resp);
}

StatusWord IAS::ChangePIN(const ByteArray &newPIN) {
  ByteDynArray resp;
  uint8_t ChangePIN[] = {0x00, 0x2C, 0x02, CIE_PIN_ID};
  return SendAPDU_SM(VarToByteArray(ChangePIN), newPIN, resp);
}

void IAS::readfile(uint16_t id, ByteDynArray &content) {
  if (ActiveSM) return readfile_SM(id, content);

  ByteDynArray resp;
  uint8_t selectFile[] = {0x00, 0xa4, 0x02, 0x04};
  uint8_t fileId[] = {static_cast<uint8_t>(HIBYTE(id)),
                      static_cast<uint8_t>(LOBYTE(id))};
  StatusWord sw;
  if ((sw = SendAPDU(VarToByteArray(selectFile), VarToByteArray(fileId),
                     resp)) != 0x9000)
    throw scard_error(sw);

  size_t cnt = 0;
  uint8_t chunk = 224;
  while (true) {
    ByteDynArray chn;
    uint8_t readFile[] = {0x00, 0xb0, static_cast<uint8_t>((cnt >> 8) & 0xff),
                          static_cast<uint8_t>(cnt & 0xff)};
    sw = SendAPDU(VarToByteArray(readFile), ByteArray(), chn, &chunk);
    if ((sw >> 8) == 0x6c) {
      uint8_t le = sw & 0xff;
      sw = SendAPDU(VarToByteArray(readFile), ByteArray(), chn, &le);
    }
    if (sw == 0x9000) {
      checkReadProgress("readfile", cnt, chn.size());
      content.append(chn);
      cnt = content.size();
      chunk = 224;
    } else {
      if (sw == 0x6282)
        content.append(chn);
      else if (sw != 0x6b00)
        throw scard_error(sw);
      break;
    }
  }
}

void IAS::readfile_SM(uint16_t id, ByteDynArray &content) {
  ByteDynArray resp;
  uint8_t selectFile[] = {0x00, 0xa4, 0x02, 0x04};
  uint8_t fileId[] = {static_cast<uint8_t>(HIBYTE(id)),
                      static_cast<uint8_t>(LOBYTE(id))};
  StatusWord sw;
  if ((sw = SendAPDU_SM(VarToByteArray(selectFile), VarToByteArray(fileId),
                        resp)) != 0x9000)
    throw scard_error(sw);

  size_t cnt = 0;
  uint8_t chunk = 224;
  while (true) {
    ByteDynArray chn;
    uint8_t readFile[] = {0x00, 0xb0, static_cast<uint8_t>((cnt >> 8) & 0xff),
                          static_cast<uint8_t>(cnt & 0xff)};
    sw = SendAPDU_SM(VarToByteArray(readFile), ByteArray(), chn, &chunk);
    if ((sw >> 8) == 0x6c) {
      uint8_t le = sw & 0xff;
      sw = SendAPDU_SM(VarToByteArray(readFile), ByteArray(), chn, &le);
    }
    if (sw == 0x9000) {
      checkReadProgress("readfile", cnt, chn.size());
      content.append(chn);
      cnt = content.size();
      chunk = 224;
    } else {
      if (sw == 0x6282)
        content.append(chn);
      else if (sw != 0x6b00)
        throw scard_error(sw);
      break;
    }
  }
}

void IAS::SelectAID_CIE(bool SM) {
  ByteDynArray resp;
  uint8_t selectCIE[] = {0x00, 0xa4, 0x04, 0x0c};
  ByteDynArray selectCIEapdu;
  StatusWord sw;
  if (SM) {
    if ((sw = SendAPDU_SM(VarToByteArray(selectCIE), CIE_AID, resp)) != 0x9000)
      throw scard_error(sw);
  } else {
    if ((sw = SendAPDU(VarToByteArray(selectCIE), CIE_AID, resp)) != 0x9000)
      throw scard_error(sw);
  }
  ActiveDF = CIE_DF::CIE;
  ActiveSM = false;
}

void IAS::ReadCIEType() {
  std::vector<uint8_t> atr(ATR.data(), ATR.data() + ATR.size());
  CIE_Type family = get_family_type(atr);
  if (family == CIE_Type::CIE_Unknown) {
    std::string hex = atr_to_hex(atr);
    LOG_ERROR("IAS::ReadCIEType - CIE not recognized, unsupported ATR: %s",
              hex.c_str());
    throw cie_unsupported_card_error(hex);
  }
  type = family;
}

void IAS::SelectAID_IAS(bool SM) {
  if (type == CIE_Type::CIE_Unknown) {
    ReadCIEType();
  }
  ByteDynArray resp;
  StatusWord sw;

  if (type >= CIE_Type::CIE_NXP) {
    uint8_t selectMF[] = {0x00, 0xa4, 0x00, 0x00};

    if (SM) {
      if ((sw = SendAPDU_SM(VarToByteArray(selectMF), ByteArray(), resp)) !=
          0x9000)
        throw scard_error(sw);
    } else {
      if ((sw = SendAPDU(VarToByteArray(selectMF), ByteArray(), resp)) !=
          0x9000)
        throw scard_error(sw);
    }
  } else {
    uint8_t selectIAS[] = {0x00, 0xa4, 0x04, 0x0c};
    if (SM) {
      if ((sw = SendAPDU_SM(VarToByteArray(selectIAS), IAS_AID, resp)) !=
          0x9000)
        throw scard_error(sw);
    } else {
      if ((sw = SendAPDU(VarToByteArray(selectIAS), IAS_AID, resp)) != 0x9000)
        throw scard_error(sw);
    }
  }

  ActiveDF = CIE_DF::IAS;
  ActiveSM = false;
}

void IAS::ReadDappPubKey(ByteDynArray &DappKey) {
  ByteDynArray resp;
  readfile(0x1004, DappKey);

  CASNParser parser;
  parser.Parse(DappKey);
  ByteDynArray module(asnUnsignedInt(asnPath(parser, {0, 0}).content));
  ByteDynArray pubKey(asnUnsignedInt(asnPath(parser, {0, 1}).content));
  validateDappKey(module, pubKey);
  DappModule = std::move(module);
  DappPubKey = std::move(pubKey);
}

void IAS::ReadPAN() { readfile(0xd003, PAN); }

void IAS::DAPP() {
  ByteDynArray resp;
  uint8_t psoVerifyAlgo = 0x41;
  uint8_t PKdScheme = 0x9B;
  uint8_t shaOID = 0x04;
  DWORD shaSize = 32;
  CSHA256 sha256;

  if (DappPubKey.isEmpty()) {
    throw logged_error("DAPP - DAPP key not available");
  }

  ByteDynArray module(VarToByteArray(defModule));
  ByteDynArray pubexp(VarToByteArray(defPubExp));
  ByteDynArray privexp(VarToByteArray(defPrivExp));

  ByteDynArray cert;
  ByteDynArray CHR, CHA, OID;

  uint8_t snIFD[] = {0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
  uint8_t CPI = 0x8A;
  uint8_t baseCHR[] = {0x00, 0x00, 0x00, 0x00};

  ByteArray baseCHRBa = VarToByteArray(baseCHR);
  ByteArray snIFDBa = VarToByteArray(snIFD);

  CHR.set(&baseCHRBa, &snIFDBa);
  CHA.set(&CA_AID, 01);
  uint8_t baseOID[] = {0x2A, 0x81, 0x22, 0xF4, 0x2A, 0x02, 0x04, 0x01};

  ByteArray baseOIDBa = VarToByteArray(baseOID);
  OID.set(&baseOIDBa, shaOID);

  ByteDynArray endEntityCert;
  endEntityCert.set(CPI, &CA_CAR, &CHR, &CHA, &OID, &module, &pubexp);

  ByteDynArray certSign, toSign;
  ByteArray endEntityCertBa =
      endEntityCert.left(CA_module.size() - shaSize - 2);

  ByteDynArray endEntityCertDigestBa = sha256.Digest(endEntityCert);

  toSign.set(0x6A, &endEntityCertBa, &endEntityCertDigestBa, 0xbc);
  CRSA caKey(CA_module, CA_privexp);

  certSign = caKey.RSA_PURE(toSign);

  ByteDynArray certVerif;
  CRSA caPubKey(CA_module, CA_pubexp);

  certVerif = caPubKey.RSA_PURE(certSign);
  ER_ASSERT(certVerif == toSign, "Signature verification error!")

  ByteDynArray PkRem;
  PkRem = ByteDynArray(endEntityCert.mid(CA_module.size() - shaSize - 2));

  cert.setASN1Tag(0x7F21, ASN1Tag(0x5F37, certSign)
                              .append(ASN1Tag(0x5F38, PkRem))
                              .append(ASN1Tag(0x42, CA_CAR)));

  uint8_t SelectKey[] = {0x00, 0x22, 0x81, 0xb6};
  uint8_t id = CIE_KEY_ExtAuth_ID;
  StatusWord sw;

  uint8_t le = 0;
  ByteArray psoVerifyAlgoBa = VarToByteArray(psoVerifyAlgo);
  ByteArray idBa = VarToByteArray(id);
  if ((sw = SendAPDU_SM(
           VarToByteArray(SelectKey),
           ASN1Tag(0x80, psoVerifyAlgoBa).append(ASN1Tag(0x83, idBa)), resp,
           &le)) != 0x9000)
    throw scard_error(sw);

  uint8_t VerifyCert[] = {0x00, 0x2A, 0x00, 0xAE};
  if ((sw = SendAPDU_SM(VarToByteArray(VerifyCert), cert, resp)) != 0x9000)
    throw scard_error(sw);

  uint8_t SetCHR[] = {0x00, 0x22, 0x81, 0xA4};

  if ((sw = SendAPDU_SM(VarToByteArray(SetCHR), ASN1Tag(0x83, CHR), resp)) !=
      0x9000)
    throw scard_error(sw);

  ByteDynArray challenge;
  uint8_t GetChallenge[] = {0x00, 0x84, 0x00, 0x00};
  uint8_t chLen = 8;

  if ((sw = SendAPDU_SM(VarToByteArray(GetChallenge), ByteArray(), challenge,
                        &chLen)) != 0x9000)
    throw scard_error(sw);

  ByteDynArray toHash;
  size_t padSize = module.size() - shaSize - 2;
  ByteDynArray PRND(padSize);
  PRND.random();
  toHash.set(&PRND, &dh_pubKey, &snIFDBa, &challenge, &dh_ICCpubKey, &dh_g,
             &dh_p, &dh_q);
  ByteDynArray toHashBa = sha256.Digest(toHash);
  toSign.set(0x6a, &PRND, &toHashBa, 0xBC);

  CRSA certKey(module, privexp);

  ByteDynArray signResp = certKey.RSA_PURE(toSign);
  ByteDynArray chResponse;
  chResponse.set(&snIFDBa, &signResp);

  uint8_t ExtAuth[] = {0x00, 0x82, 0x00, 0x00};
  if ((sw = SendAPDU_SM(VarToByteArray(ExtAuth), chResponse, resp)) != 0x9000)
    throw scard_error(sw);

  uint8_t IntAuth[] = {0x00, 0x22, 0x41, 0xa4};
  uint8_t Val82 = 0x82;
  ByteArray IntAuthBa = VarToByteArray(IntAuth);
  ByteArray Val82Ba = VarToByteArray(Val82);
  ByteArray PKdSchemeBa = VarToByteArray(PKdScheme);

  if ((sw = SendAPDU_SM(
           VarToByteArray(IntAuth),
           ASN1Tag(0x84, Val82Ba).append(ASN1Tag(0x80, PKdSchemeBa)), resp)) !=
      0x9000)
    throw scard_error(sw);

  ByteDynArray rndIFD(8);
  rndIFD.random();
  uint8_t GiveRandom[] = {0x00, 0x88, 0x00, 0x00};
  if ((sw = SendAPDU_SM(VarToByteArray(GiveRandom), rndIFD, resp, 0)) != 0x9000)
    throw scard_error(sw);

  ByteDynArray SN_ICC = ByteDynArray(resp.mid(0, 8));

  CRSA intAuthKey(DappModule, DappPubKey);
  ByteArray respBa = resp.mid(8);

  ByteDynArray intAuthResp = intAuthKey.RSA_PURE(respBa);
  ER_ASSERT(intAuthResp[0] == 0x6a, "Chip authentication error");
  ByteArray PRND2 = intAuthResp.mid(1, intAuthResp.size() - 32 - 2);
  ByteArray hashICC = intAuthResp.mid(PRND2.size() + 1, 32);

  ByteDynArray toHashIFD;
  toHashIFD.set(&PRND2, &dh_ICCpubKey, &SN_ICC, &rndIFD, &dh_pubKey, &dh_g,
                &dh_p, &dh_q);

  ByteDynArray calcHashIFD = sha256.Digest(toHashIFD);

  ER_ASSERT(ctEqual(calcHashIFD, hashICC), "Chip authentication error")
  ER_ASSERT(intAuthResp.right(1)[0] == 0xbc, "Chip authentication error");

  ByteArray challengeBa = challenge.right(4);
  ByteArray rndIFDBa = rndIFD.right(4);
  sessSSC.set(&challengeBa, &rndIFDBa);
  ActiveSM = true;
}

void IAS::DHKeyExchange() {
  CASNParser asn1;

  // The group must have been validated by InitDHParam(); never run the key
  // exchange on missing parameters.
  if (dh_g.isEmpty() || dh_p.isEmpty() || dh_q.isEmpty())
    throw logged_error("DHKeyExchange - DH parameters not initialised");

  ByteDynArray secret, resp, d1;

  BnCtx bnCtx = bnCtxNew();
  Bn p = bnFromBytes(dh_p), q = bnFromBytes(dh_q), g = bnFromBytes(dh_g);

  // Ephemeral private exponent: uniform in [2, q-1] from the private-key DRBG
  // (the former code drew q.size() raw bytes and only compared the top byte,
  // which is neither uniform nor bounded by q).
  Bn x = bnNew();
  do {
    if (!BN_priv_rand_range_ex(x.get(), q.get(), 0, bnCtx.get()))
      throw logged_error("DH private exponent generation failed");
  } while (BN_is_zero(x.get()) || BN_is_one(x.get()));
  BN_set_flags(x.get(), BN_FLG_CONSTTIME);

  dh_pubKey = dhModExp(g.get(), x.get(), p.get(), bnCtx.get());

  uint8_t algo = 0x9b;
  uint8_t keyId = CIE_KEY_DH_ID;
  ByteArray algoBa = VarToByteArray(algo);
  ByteArray keyIdBa = VarToByteArray(keyId);

  d1.setASN1Tag(0x80, algoBa)
      .append(ASN1Tag(0x83, keyIdBa))
      .append(ASN1Tag(0x91, dh_pubKey));

  uint8_t MSE_SET[] = {0x00, 0x22, 0x41, 0xa6};
  StatusWord sw;
  if ((sw = SendAPDU(VarToByteArray(MSE_SET), d1, resp)) != 0x9000)
    throw scard_error(sw);
  uint8_t GET_DATA[] = {0x00, 0xcb, 0x3f, 0xff};
  uint8_t GET_DATA_Data[] = {0x4d, 0x04, 0xa6, 0x02, 0x91, 0x00};
  if ((sw = SendAPDU(VarToByteArray(GET_DATA), VarToByteArray(GET_DATA_Data),
                     resp)) != 0x9000)
    throw scard_error(sw);

  asn1.Parse(resp);
  dh_ICCpubKey = asnPath(asn1, {0, 0}).content;
  validateDhPublicKey(dh_ICCpubKey, dh_p, dh_q);

  Bn iccPub = bnFromBytes(dh_ICCpubKey);
  secret = dhModExp(iccPub.get(), x.get(), p.get(), bnCtx.get());

  CSHA256 sha256;

  uint8_t diffENC[] = {0x00, 0x00, 0x00, 0x01};
  uint8_t diffMAC[] = {0x00, 0x00, 0x00, 0x02};

  sessENC = ByteDynArray(
      sha256.Digest(ByteDynArray(secret).append(VarToByteArray(diffENC)))
          .left(16));
  sessMAC = ByteDynArray(
      sha256.Digest(ByteDynArray(secret).append(VarToByteArray(diffMAC)))
          .left(16));

  sessSSC.resize(8);
  sessSSC.fill(0);
  sessSSC[7] = 1;

  ActiveSM = true;
}

void IAS::increment(ByteArray &seq) {
  for (size_t i = seq.size(); i-- > 0;) {
    if (seq[i] < 255) {
      seq[i]++;
      for (size_t j = i + 1; j < seq.size(); j++) seq[j] = 0;
      return;
    }
  }
}

ByteDynArray IAS::SM(const ByteArray &keyEnc, const ByteArray &keySig,
                     const ByteArray &apdu, ByteArray &seq) {
  increment(seq);

  ByteDynArray smHead;
  smHead = ByteDynArray(apdu.left(4));
  smHead[0] |= 0x0C;
  auto calcMac = ISOPad(ByteDynArray(seq).append(smHead));

  ByteDynArray iv(8);
  iv.fill(0);  // IV for APDU encryption and signature should be 0. Please refer
               // to IAS specification §7.1.9 Secure messaging – Command APDU
               // protection

  CDES3 encDes(keyEnc, iv);

  CMAC sigMac(keySig, iv);

  uint8_t Val01 = 1;

  ByteDynArray datafield, doob;
  size_t apduSize = apdu.size();
  if (apdu[4] != 0 && apdu.size() > 5) {
    ByteDynArray enc = encDes.RawEncode(ISOPad(apdu.mid(5, apdu[4])));

    if ((apdu[1] & 1) == 0)
      doob.setASN1Tag(0x87, VarToByteDynArray(Val01).append(enc));
    else
      doob.setASN1Tag(0x85, enc);

    calcMac.append(doob);
    datafield.append(doob);
  }
  if (apdu[4] == 0 && apdu.size() > 7) {
    ByteDynArray enc =
        encDes.RawEncode(ISOPad(apdu.mid(7, (apdu[5] << 8) | apdu[6])));
    if ((apdu[1] & 1) == 0)
      doob.setASN1Tag(0x87, VarToByteDynArray(Val01).append(enc));
    else
      doob.setASN1Tag(0x85, enc);

    calcMac.append(doob);
    datafield.append(doob);
  }
  if (apduSize == 5 || apduSize == static_cast<size_t>(apdu[4] + 6)) {
    uint8_t le = apdu[apdu.size() - 1];
    ByteArray leBa = VarToByteArray(le);
    doob.setASN1Tag(0x97, leBa);
    calcMac.append(doob);
    datafield.append(doob);
  }

  ByteDynArray macBa = sigMac.Mac(ISOPad(calcMac));

  ByteDynArray tagMacBa = ASN1Tag(0x8e, macBa);
  datafield.append(tagMacBa);

  ByteDynArray elabResp;
  if (datafield.size() < 0x100)
    elabResp.set(&smHead, static_cast<uint8_t>(datafield.size()), &datafield,
                 static_cast<uint8_t>(0x00));
  else {
    size_t len = datafield.size();
    auto lenBA = VarToByteArray(len);
    ByteArray lenBa = lenBA.reverse().right(3);

    elabResp.set(&smHead, &lenBa, &datafield, static_cast<uint8_t>(0x00),
                 static_cast<uint8_t>(0x00));
  }

  return elabResp;
}

StatusWord IAS::respSM(const ByteArray &keyEnc, const ByteArray &keySig,
                       const ByteArray &resp, ByteArray &seq,
                       ByteDynArray &elabResp) {
  increment(seq);
  DWORD index, llen, lgn;
  StatusWord sw = 0xffff;
  bool haveSw = false;
  ByteDynArray encData;
  ByteDynArray respMac, calcMac;
  ByteDynArray iv(8);
  iv.fill(
      0);  // IV for APDU encryption should be 0. Please refer to IAS
           // specification §7.1.9 Secure messaging – Command APDU protection
  CDES3 encDes(keyEnc, iv);
  CMAC sigMac(keySig, iv);

  // A truncated or bit-flipped Secure Messaging response (typical of an
  // RF link drop on a contactless reader) can fail in several different
  // ways in the block below: an out-of-bounds tag/length byte access
  // (ByteArray::operator[] throws logged_error), an explicit malformed-tag
  // check, or a MAC mismatch. None of these mean the card *deliberately*
  // reported an error -- they are all symptoms of "the bytes we got
  // cannot be trusted", so every logged_error raised while parsing or
  // verifying this response is reclassified as card_link_error so
  // callers can retry with a fresh PACE/DH session instead of failing
  // silently or misclassifying this as a permanent card error.
  try {
    calcMac = ByteDynArray(seq);
    index = 0;
    do {
      if (resp[index] == 0x99) {
        if (resp[index + 1] != 0x02)
          throw logged_error("Invalid status word length");
        calcMac.append(resp.mid(index, resp[index + 1] + 2));
        sw = resp[index + 2] << 8 | resp[index + 3];
        haveSw = true;
        index += 4;
      } else if (resp[index] == 0x8e) {
        if (resp[index + 1] != 0x08) throw logged_error("Invalid MAC length");
        respMac = ByteDynArray(resp.mid(index + 2, 8));
        index += 10;
        // The MAC covers everything before it; nothing may follow it.
        if (index != resp.size())
          throw logged_error("Data after the MAC in Secure Messaging response");
      } else if (resp[index] == 0x85) {
        if (resp[index + 1] > 0x80) {
          llen = resp[index + 1] - 0x80;
          if (llen == 1)
            lgn = resp[index + 2];
          else if (llen == 2)
            lgn = (resp[index + 2] << 8) | resp[index + 3];
          else
            throw logged_error(stdPrintf("Invalid ASN.1 length: %lu",
                                         static_cast<unsigned long>(llen)));
          encData = ByteDynArray(resp.mid(index + llen + 2, lgn));
          calcMac.append(resp.mid(index, lgn + llen + 2));
          index += llen + lgn + 2;
        } else {
          encData = ByteDynArray(resp.mid(index + 2, resp[index + 1]));
          calcMac.append(resp.mid(index, resp[index + 1] + 2));
          index += resp[index + 1] + 2;
        }
      } else if (resp[index] == 0x87) {
        if (resp[index + 1] > 0x80) {
          llen = resp[index + 1] - 0x80;
          if (llen == 1)
            lgn = resp[index + 2];
          else if (llen == 2)
            lgn = (resp[index + 2] << 8) | resp[index + 3];
          else
            throw logged_error(stdPrintf("Invalid ASN.1 length: %lu",
                                         static_cast<unsigned long>(llen)));
          if (lgn < 1)
            throw logged_error("Invalid tag 0x87 length: missing padding byte");
          encData = ByteDynArray(resp.mid(index + llen + 3, lgn - 1));
          calcMac.append(resp.mid(index, lgn + llen + 2));
          index += llen + lgn + 2;
        } else {
          if (resp[index + 1] < 1)
            throw logged_error("Invalid tag 0x87 length: missing padding byte");
          encData = ByteDynArray(resp.mid(index + 3, resp[index + 1] - 1));
          calcMac.append(resp.mid(index, resp[index + 1] + 2));
          index += resp[index + 1] + 2;
        }
      } else
        throw logged_error("Unrecognized tag in Secure Messaging response");
    } while (index < resp.size());

    // The status word DO is mandatory and the MAC must be present and equal.
    if (!haveSw)
      throw logged_error("Secure Messaging response without status word");
    auto smMac = sigMac.Mac(ISOPad(calcMac));
    ER_ASSERT(ctEqual(smMac, respMac), "Chip response checksum error")
  } catch (const logged_error &e) {
    throw card_link_error(std::string("SM response: ") + e.what());
  }

  if (!encData.isEmpty()) {
    elabResp = encDes.RawDecode(encData);
    elabResp.resize(RemoveISOPad(elabResp), true);
  } else
    elabResp.clear();

  return sw;
}

StatusWord IAS::getResp(const ByteDynArray &resp, StatusWord sw,
                        ByteDynArray &elabresp) {
  elabresp.clear();
  if (resp.size() != 0) elabresp.append(resp);

  ByteDynArray curresp;
  for (size_t round = 0;; ++round) {
    if ((sw >> 8) == 0x61) {
      if (round >= kMaxGetResponseRounds)
        throw logged_error("getResp - too many GET RESPONSE rounds");
      uint8_t ln = sw & 0xff;
      if (ln != 0) {
        uint8_t apdu[] = {0x00, 0xc0, 0x00, 0x00, ln};
        sw = token.Transmit(VarToByteArray(apdu), &curresp);
        elabresp.append(curresp);
        return sw;
      } else {
        uint8_t apdu[] = {0x00, 0xc0, 0x00, 0x00, 0x00};
        sw = token.Transmit(VarToByteArray(apdu), &curresp);
        if (curresp.isEmpty() && (sw >> 8) == 0x61)
          throw logged_error("getResp - GET RESPONSE made no progress");
        elabresp.append(curresp);
      }
    } else {
      return sw;
    }
  }
}

StatusWord IAS::getResp_SM(const ByteArray &resp, StatusWord sw,
                           ByteDynArray &elabresp) {
  ByteDynArray s, ap;
  CASNParser p;
  elabresp.clear();
  if (resp.size() != 0) elabresp.append(resp);

  ByteDynArray curresp;
  for (size_t round = 0;; ++round) {
    if ((sw >> 8) == 0x61) {
      if (round >= kMaxGetResponseRounds)
        throw logged_error("getResp_SM - too many GET RESPONSE rounds");
      uint8_t ln = sw & 0xff;
      if (ln != 0) {
        uint8_t apdu[] = {0x00, 0xc0, 0x00, 0x00, ln};
        sw = token.Transmit(VarToByteArray(apdu), &curresp);
        if (curresp.isEmpty() && (sw >> 8) == 0x61)
          throw logged_error("getResp_SM - GET RESPONSE made no progress");
        elabresp.append(curresp);
        if (sw == 0x9000) break;
        if ((sw >> 8) != 0x61) throw scard_error(sw);
      } else {
        uint8_t apdu[] = {0x0c, 0xc0, 0x00, 0x00, 0x00};
        sw = token.Transmit(VarToByteArray(apdu), &curresp);
        if (curresp.isEmpty() && (sw >> 8) == 0x61)
          throw logged_error("getResp_SM - GET RESPONSE made no progress");
        elabresp.append(curresp);
      }
    } else if (sw == 0x9000 || sw == 0x6b00 || sw == 0x6282)
      break;
    else
      return sw;
  }
  return respSM(sessENC, sessMAC, elabresp, sessSSC, elabresp);
}

StatusWord IAS::SendAPDU_SM(ByteArray head, ByteArray data, ByteDynArray &resp,
                            uint8_t *le) {
  ByteDynArray smApdu;
  ByteDynArray s, curresp;
  ByteArray emptyBa;
  // `le` is optional: only look at it when present.
  uint8_t leVal = le != nullptr ? *le : 0;
  ByteArray leBa = VarToByteArray(leVal);

  StatusWord sw;
  if (data.size() < 0xE7) {
    smApdu.set(&head, static_cast<uint8_t>(data.size()), &data,
               (le == nullptr) ? &emptyBa : &leBa);

    smApdu = SM(sessENC, sessMAC, smApdu, sessSSC);
    sw = token.Transmit(smApdu, &curresp);
    sw = getResp_SM(curresp, sw, resp);

    return sw;
  } else {
    // Note: in some cases the card returns 61xx between commands during
    // chaining. This is a significant issue because the GET RESPONSE seems to
    // break the chaining. This may be a reader driver issue; so far observed
    // only on a Win7 virtual machine with the reader shared with the host.

    size_t i = 0;
    uint8_t cla = head[0];
    while (true) {
      s = ByteDynArray(data.mid(i, std::min<size_t>(0xE7, data.size() - i)));
      i += s.size();
      if (i != data.size())
        head[0] = cla | 0x10;
      else
        head[0] = cla;
      if (s.size() != 0)
        smApdu.set(&head, static_cast<BYTE>(s.size()), &s,
                   (le == nullptr || i < data.size()) ? &emptyBa : &leBa);
      else
        smApdu.set(&head,
                   (le == nullptr || i < data.size()) ? &emptyBa : &leBa);

      smApdu = SM(sessENC, sessMAC, smApdu, sessSSC);
      sw = token.Transmit(smApdu, &curresp);
      sw = getResp_SM(curresp, sw, resp);

      if (i == data.size()) return sw;
      if (sw != 0x9000) throw scard_error(sw);
    }
  }
}

StatusWord IAS::SendAPDU(ByteArray head, ByteArray data, ByteDynArray &resp,
                         uint8_t *le) {
  ByteArray emptyBa;
  // `le` is optional: only look at it when present.
  uint8_t leVal = le != nullptr ? *le : 0;
  ByteArray leBa = VarToByteArray(leVal);

  ByteDynArray apdu, curresp;
  auto ds = data.size();

  if (ds > 255) {
    size_t i = 0;
    uint8_t cla = head[0];
    while (true) {
      auto s = data.mid(i, std::min<size_t>(data.size() - i, 255));
      i += s.size();
      if (i != data.size())
        head[0] = (cla | 0x10);
      else
        head[0] = cla;

      apdu.set(&head, static_cast<BYTE>(s.size()), &s,
               le == nullptr ? &emptyBa : &leBa);

      StatusWord sw = token.Transmit(apdu, &curresp);
      if (i == data.size()) {
        sw = getResp(curresp, sw, resp);

        return sw;
      }

      if (sw != 0x9000) throw scard_error(sw);
    }
  } else {
    if (data.size() != 0)
      apdu.set(&head, static_cast<BYTE>(data.size()), &data,
               le == nullptr ? &emptyBa : &leBa);
    else
      apdu.set(&head, le == nullptr ? &emptyBa : &leBa);

    StatusWord sw = token.Transmit(apdu, &curresp);

    sw = getResp(curresp, sw, resp);

    return sw;
  }
}

void IAS::InitDHParam() {
  ByteDynArray resp;

  CASNParser parser;
  StatusWord sw;

  if (type == CIE_Type::CIE_Gemalto) {
    uint8_t getDHDoup[] = {00, 0xcb, 0x3f, 0xff};
    uint8_t getDHDuopData[] = {0x4d, 0x08, 0x70, 0x06, 0xBF,
                               0xA1, 0x01, 0x02, 0xA3, 0x80};

    if ((sw = SendAPDU(VarToByteArray(getDHDoup), VarToByteArray(getDHDuopData),
                       resp)) != 0x9000)
      throw scard_error(sw);

    parser.Parse(resp);

    dh_g = asnPath(parser, {0, 0, 0, 0}).content;
    dh_p = asnPath(parser, {0, 0, 0, 1}).content;
    dh_q = asnPath(parser, {0, 0, 0, 2}).content;
  } else if (type == CIE_Type::CIE_NXP || type == CIE_Type::CIE_STM ||
             type == CIE_Type::CIE_STM2 || type == CIE_Type::CIE_STM3 ||
             type == CIE_Type::CIE_ACTALIS || type == CIE_Type::CIE_BIT4ID) {
    uint8_t getDHDoup[] = {00, 0xcb, 0x3f, 0xff};
    uint8_t getDHDuopData_g[] = {0x4D, 0x0A, 0x70, 0x08, 0xBF, 0xA1,
                                 0x01, 0x04, 0xA3, 0x02, 0x97, 0x00};

    if ((sw = SendAPDU(VarToByteArray(getDHDoup),
                       VarToByteArray(getDHDuopData_g), resp)) != 0x9000)
      throw scard_error(sw);
    parser.Parse(resp);
    dh_g = asnPath(parser, {0, 0, 0, 0}).content;

    uint8_t getDHDuopData_p[] = {0x4D, 0x0A, 0x70, 0x08, 0xBF, 0xA1,
                                 0x01, 0x04, 0xA3, 0x02, 0x98, 0x00};
    if ((sw = SendAPDU(VarToByteArray(getDHDoup),
                       VarToByteArray(getDHDuopData_p), resp)) != 0x9000)
      throw scard_error(sw);
    parser.Parse(resp);
    dh_p = asnPath(parser, {0, 0, 0, 0}).content;

    uint8_t getDHDuopData_q[] = {0x4D, 0x0A, 0x70, 0x08, 0xBF, 0xA1,
                                 0x01, 0x04, 0xA3, 0x02, 0x99, 0x00};
    if ((sw = SendAPDU(VarToByteArray(getDHDoup),
                       VarToByteArray(getDHDuopData_q), resp)) != 0x9000)
      throw scard_error(sw);
    parser.Parse(resp);
    dh_q = asnPath(parser, {0, 0, 0, 0}).content;
  } else
    throw logged_error("InitDHParam - CIE type not recognized");

  validateDhParams(dh_g, dh_p, dh_q);
}

void IAS::InitExtAuthKeyParam() {
  ByteDynArray resp;

  uint8_t getKeyDoup[] = {00, 0xcb, 0x3f, 0xff};
  uint8_t getKeyDuopData[] = {
      0x4d, 0x09, 0x70, 0x07, 0xBF, 0xA0, CIE_KEY_ExtAuth_ID & 0x7f,
      0x03, 0x7F, 0x49, 0x80};
  StatusWord sw;
  if ((sw = SendAPDU(VarToByteArray(getKeyDoup), VarToByteArray(getKeyDuopData),
                     resp)) != 0x9000)
    throw scard_error(sw);

  CASNParser parser;
  parser.Parse(resp);

  CASNTagArray &keyTags = asnPath(parser, {0, 0, 0}).tags;
  CA_module = ByteDynArray(asnRequireTag(keyTags, 0x81).content);
  CA_pubexp = ByteDynArray(asnRequireTag(keyTags, 0x82).content);
  CA_privexp = ByteDynArray(baExtAuth_PrivExp);
  CA_CHR = ByteDynArray(asnRequireTag(keyTags, 0x5F20).content);
  CA_CHA = ByteDynArray(asnRequireTag(keyTags, 0x5F4C).content);
  CA_CAR = ByteDynArray(CA_CHR.mid(4));
  CA_AID = ByteDynArray(CA_CHA.left(6));
}

void IAS::SetCardContext(void *pCardData) {
  token.setTransmitCallbackData(pCardData);
}

void IAS::Deauthenticate() { token.Reset(true); }

extern uint8_t encMod[];
extern uint8_t encPriv[];
extern uint8_t encPub[];

void IAS::InitEncKey() {
  // Use the intAuth key for services to decrypt the certificate
  std::string strPAN;
  dumpHexData(PAN.mid(5, 6), strPAN, false);

  uint8_t mseSet[] = {0x00, 0x22, 0x41, 0xa4};
  uint8_t mseSetData[] = {0x80, 0x01, 0x02, 0x84, 0x01, 0x83};
  ByteDynArray resp;
  StatusWord sw;
  if (sessSSC.isEmpty()) {
    if ((sw = SendAPDU(VarToByteArray(mseSet), VarToByteArray(mseSetData),
                       resp)) != 0x9000) {
      Log.writePure("sendapdu1 error: %x", sw);
      throw scard_error(sw);
    }
    uint8_t intAuth[] = {0x00, 0x88, 0x00, 0x00};
    if ((sw = SendAPDU(VarToByteArray(intAuth),
                       ByteArray(reinterpret_cast<BYTE *>(
                                     const_cast<char *>(strPAN.c_str())),
                                 strPAN.length()),
                       resp)) != 0x9000) {
      Log.writePure("sendapdu2 error: %x", sw);
      throw scard_error(sw);
    }
  } else {
    if ((sw = SendAPDU_SM(VarToByteArray(mseSet), VarToByteArray(mseSetData),
                          resp)) != 0x9000) {
      Log.writePure("sendapdu3 error: %x", sw);
      throw scard_error(sw);
    }
    uint8_t intAuth[] = {0x00, 0x88, 0x00, 0x00};
    if ((sw = SendAPDU_SM(VarToByteArray(intAuth),
                          ByteArray(reinterpret_cast<BYTE *>(
                                        const_cast<char *>(strPAN.c_str())),
                                    strPAN.length()),
                          resp)) != 0x9000) {
      Log.writePure("sendapdu4 error: %x", sw);
      throw scard_error(sw);
    }
  }

  CSHA512 sha512;
  auto cardSeed = sha512.Digest(resp);
  CardEncKey = ByteDynArray(cardSeed.left(32));
  CardEncIv = ByteDynArray(cardSeed.mid(32).left(16));
}

void IAS::SetCache(const char *PAN, const ByteArray &certificate,
                   const ByteArray &FirstPIN) {
  ByteDynArray encCert, encPIN;
  CAES enc(CardEncKey, CardEncIv);

  encCert = enc.Encode(certificate);
  encPIN = enc.Encode(FirstPIN);
  CacheSetData(PAN, encCert.data(), static_cast<int>(encCert.size()),
               encPIN.data(), static_cast<int>(encPIN.size()));
}

int integrity = 0;
bool IsLowIntegrity() { return integrity == 1; }

void IAS::GetFirstPIN(ByteDynArray &PIN) {
  std::string PANStr;
  dumpHexData(PAN.mid(5, 6), PANStr, false);
  std::vector<BYTE> EncPINBuf;
  CacheGetPIN(PANStr.c_str(), EncPINBuf);

  CAES enc(CardEncKey, CardEncIv);
  PIN = enc.Decode(ByteArray(EncPINBuf.data(), EncPINBuf.size()));
  // Zero the encrypted PIN buffer now that it has been decoded.
  OPENSSL_cleanse(EncPINBuf.data(), EncPINBuf.size());
}

bool IAS::IsValidPinLength(size_t len) {
  return len == kFullPinLen || len == kPinSecondHalfLen;
}

void IAS::ComposeFullPIN(const ByteArray &Pin, ByteDynArray &FullPIN) {
  if (Pin.size() != kFullPinLen) GetFirstPIN(FullPIN);
  FullPIN.append(Pin);
}

bool IAS::IsEnrolled() {
  std::string PANStr;
  dumpHexData(PAN.mid(5, 6), PANStr, false);
  return CacheExists(PANStr.c_str());
}

bool IAS::IsEnrolled(const char *szPAN) { return CacheExists(szPAN); }

bool IAS::Unenroll(const char *szPAN) { return CacheRemove(szPAN); }

bool IAS::Unenroll() {
  std::string PANStr;
  dumpHexData(PAN.mid(5, 6), PANStr, false);
  return CacheRemove(PANStr.c_str());
}

void IAS::GetCertificate(ByteDynArray &certificate, bool askEnable) {
  if (!Certificate.isEmpty()) {
    certificate = Certificate;
    return;
  }

  std::string PANStr;
  dumpHexData(PAN.mid(5, 6), PANStr, false);

  // The certificate (EF 1003) can only be read on-card after a successful
  // PIN verification, so there is no no-PIN card fallback: the only source
  // available here is the local cache written when the card was paired
  // (cie_enable / CIE ID), which holds the certificate encrypted with the
  // card-derived key (hence InitEncKey() must have been called).
  if (CacheExists(PANStr.c_str())) {
    try {
      std::vector<BYTE> certEncBuf;
      CacheGetCertificate(PANStr.c_str(), certEncBuf);

      CAES enc(CardEncKey, CardEncIv);
      certificate = enc.Decode(ByteArray(certEncBuf.data(), certEncBuf.size()));
      Certificate = certificate;
      return;
    } catch (const std::exception &e) {
      Log.writePure("IAS::GetCertificate - cache unusable: %s", e.what());
      certificate.clear();
    }
  }

  Log.writePure(
      "IAS::GetCertificate - no certificate available for this card: pair it "
      "first with CIE ID or cie_enable (the certificate requires the PIN)");

  if (askEnable) {
    notifyCardNotRegistered(PANStr.c_str());
  }
  certificate.clear();
}

uint8_t IAS::GetSODDigestAlg(const ByteArray &SOD) {
  CASNParser parser;
  uint8_t OID_SHA512[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
  uint8_t OID_SHA256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};

  parser.Parse(SOD);

  std::string dump;
  dumpHexData(SOD, dump);

  CASNTag &SODTag = asnRoot(parser);

  CASNTag &temp = SODTag.Child(0, 0x30);

  CASNTag &temp2 = temp.Child(1, 0xA0).Child(0, 0x30);

  const auto &digestAlgo =
      temp2.Child(1, 0x31).Child(0, 0x30).Child(0, 6).content;

  if (digestAlgo == VarToByteArray(OID_SHA256)) {
    return 1;
  } else if (digestAlgo == VarToByteArray(OID_SHA512)) {
    return 2;
  } else
    throw logged_error("GetSODDigestAlg - Digest algorithm not supported");
}

namespace {

struct X509Deleter {
  void operator()(X509 *x) const { X509_free(x); }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

struct X509StoreDeleter {
  void operator()(X509_STORE *s) const { X509_STORE_free(s); }
};
using X509StorePtr = std::unique_ptr<X509_STORE, X509StoreDeleter>;

struct X509StoreCtxDeleter {
  void operator()(X509_STORE_CTX *c) const { X509_STORE_CTX_free(c); }
};
using X509StoreCtxPtr = std::unique_ptr<X509_STORE_CTX, X509StoreCtxDeleter>;

struct X509StackDeleter {
  void operator()(STACK_OF(X509) * s) const { sk_X509_pop_free(s, X509_free); }
};
using X509StackPtr = std::unique_ptr<STACK_OF(X509), X509StackDeleter>;

X509Ptr parseCert(const ByteArray &der, const char *what) {
  const unsigned char *p = der.data();
  X509Ptr x(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
  if (!x || p != der.data() + der.size())
    throw logged_error(stdPrintf("%s: invalid X.509 certificate", what));
  return x;
}

}  // namespace

void IAS::VerifyDocumentSignerChain(
    const ByteArray &dsCertDer, const std::vector<ByteArray> &trustedRoots,
    const std::vector<ByteArray> &intermediates) {
  X509Ptr ds = parseCert(dsCertDer, "SOD signer certificate");

  X509StorePtr store(X509_STORE_new());
  X509StackPtr untrusted(sk_X509_new_null());
  X509StoreCtxPtr ctx(X509_STORE_CTX_new());
  if (!store || !untrusted || !ctx)
    throw logged_error("SOD signer chain: OpenSSL allocation failed");

  for (const auto &root : trustedRoots) {
    X509Ptr x = parseCert(root, "trusted CSCA");
    if (!X509_STORE_add_cert(store.get(), x.get()))
      throw logged_error("SOD signer chain: cannot add trusted CSCA");
  }
  for (const auto &inter : intermediates) {
    X509Ptr x = parseCert(inter, "CSCA link certificate");
    if (!sk_X509_push(untrusted.get(), x.get()))
      throw logged_error("SOD signer chain: cannot add intermediate");
    x.release();  // owned by the stack now
  }

  // The certificates' validity period is not evaluated: the card (and the
  // Document Signer it embeds) outlives it, and a SOD has no trustworthy
  // signing time to evaluate it against.
  X509_STORE_set_flags(store.get(), X509_V_FLAG_NO_CHECK_TIME);

  if (!X509_STORE_CTX_init(ctx.get(), store.get(), ds.get(), untrusted.get()))
    throw logged_error("SOD signer chain: X509_STORE_CTX_init failed");
  if (X509_verify_cert(ctx.get()) != 1) {
    std::string why =
        X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx.get()));
    ERR_clear_error();
    throw logged_error(
        "SOD signer certificate does not chain to a trusted CSCA: " + why);
  }
}

void IAS::VerifyDocumentSignerChain(const ByteArray &dsCertDer) {
  std::vector<ByteArray> roots, links;
  for (const auto &c : csca::kRoots) roots.emplace_back(c.data, c.size);
  for (const auto &c : csca::kLinkCerts) links.emplace_back(c.data, c.size);
  VerifyDocumentSignerChain(dsCertDer, roots, links);
}

void IAS::VerifyLdsSecurityObject(
    const ByteArray &lds, uint8_t version, const ByteArray &hashOid,
    const std::map<uint8_t, ByteDynArray> &hashSet) {
  // Nothing read from the card would be authenticated by an empty set.
  if (hashSet.empty())
    throw logged_error("SOD verification - no data group digests to check");

  CASNParser parser;
  parser.Parse(lds);
  CASNTag &so = asnRoot(parser).CheckTag(0x30);
  so.Child(0, 02).Verify(VarToByteArray(version));
  so.Child(1, 0x30).Child(0, 06).Verify(hashOid);

  // Every data group digest the SOD announces for a file we read has to match
  // what we computed. DGs listed in the SOD that were not read are ignored:
  // no card data depends on them.
  std::set<uint8_t> listed;
  for (const auto &tagPtr : so.Child(2, 0x30).tags) {
    CASNTag &hashDG = tagPtr->CheckTag(0x30);
    uint8_t num = asnDgNumber(hashDG.Child(0, 02).content);
    const CASNTag &dgHash = hashDG.Child(1, 04);

    if (!listed.insert(num).second)
      throw logged_error(
          stdPrintf("SOD verification - duplicate digest for DG %02X", num));

    auto it = hashSet.find(num);
    if (it == hashSet.end()) continue;
    if (it->second.isEmpty() || it->second != dgHash.content)
      throw logged_error(
          stdPrintf("SOD verification - digest mismatch for DG %02X", num));
  }

  // Conversely, every file we read has to be covered by the SOD, otherwise its
  // content is unauthenticated.
  for (const auto &entry : hashSet)
    if (listed.find(entry.first) == listed.end())
      throw logged_error(stdPrintf(
          "SOD verification - no digest in the SOD for DG %02X", entry.first));
}

void IAS::VerificaSODPSS(const ByteArray &SOD,
                         const std::map<uint8_t, ByteDynArray> &hashSet) {
  CASNParser parser;
  parser.Parse(SOD);

  std::string dump;
  dumpHexData(SOD, dump);

  CASNTag &SODTag = asnRoot(parser);

  CASNTag &temp = SODTag.Child(0, 0x30);

  /* Check the contentInfo OID (signedData) */
  uint8_t OID[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
  temp.Child(0, 06).Verify(VarToByteArray(OID));

  uint8_t val3 = 3;
  CASNTag &temp2 = temp.Child(1, 0xA0).Child(0, 0x30);
  temp2.Child(0, 2).Verify(VarToByteArray(val3));

  uint8_t OID_SHA512[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
  temp2.Child(1, 0x31).Child(0, 0x30).Child(0, 6).Verify(
      VarToByteArray(OID_SHA512));

  uint8_t OID3[] = {0x67, 0x81, 0x08, 0x01, 0x01, 0x01};
  temp2.Child(2, 0x30).Child(0, 06).Verify(VarToByteArray(OID3));

  /* The SHA-512 digests of the data groups that were read */
  ByteArray ttData = temp2.Child(2, 0x30).Child(1, 0xA0).Child(0, 04).content;

  CASNParser ttParser;
  ttParser.Parse(ttData);
  CASNTag &signedData = asnRoot(ttParser);
  signedData.CheckTag(0x30);

  /* The signer certificate */
  CASNTag &signerCert = temp2.Child(3, 0xA0).Child(0, 0x30);

  CASNTag &temp3 = temp2.Child(4, 0x31).Child(0, 0x30);
  uint8_t val1 = 1;
  temp3.Child(0, 02).Verify(VarToByteArray(val1));

  CASNTag &issuerName = temp3.Child(1, 0x30).Child(0, 0x30);
  CASNTag &signerSerial = temp3.Child(1, 0x30).Child(1, 02);

  temp3.Child(2, 0x30).Child(0, 06).Verify(VarToByteArray(OID_SHA512));

  CASNTag &signerInfo = temp3.Child(3, 0xA0);

  uint8_t OID4[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03};
  signerInfo.Child(0, 0x30).Child(0, 06).Verify(VarToByteArray(OID4));

  uint8_t OID5[] = {0x67, 0x81, 0x08, 0x01, 0x01, 0x01};
  signerInfo.Child(0, 0x30).Child(1, 0x31).Child(0, 06).Verify(
      VarToByteArray(OID5));

  uint8_t OID6[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
  signerInfo.Child(1, 0x30).Child(0, 06).Verify(VarToByteArray(OID6));

  CASNTag &digest =
      temp3.Child(3, 0xA0).Child(1, 0x30).Child(1, 0x31).Child(0, 04);
  ByteArray digest_ =
      SOD.mid(static_cast<int>(digest.startPos),
              static_cast<int>(digest.endPos - digest.startPos));

  uint8_t OID_RSAPSS[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A};
  auto &signAlgo = temp3.Child(4, 0x30).Child(0, 06).content;
  auto &digestAlgo = temp3.Child(4, 0x30)
                         .Child(1, 0x30)
                         .Child(0, 0xA0)
                         .Child(0, 0x30)
                         .Child(0, 06)
                         .content;

  if (digestAlgo != VarToByteArray(OID_SHA512))
    throw logged_error("VerificaSODPSS - Digest algorithm not valid");
  if (signAlgo != VarToByteArray(OID_RSAPSS))
    throw logged_error("VerificaSODPSS - Digest algorithm not valid");

  CSHA512 sha512;
  ByteArray toHash =
      ttData.mid(static_cast<int>(signedData.startPos),
                 static_cast<int>(signedData.endPos - signedData.startPos));
  ByteDynArray calcDigest_ = sha512.Digest(toHash);

  if (calcDigest_ != digest.content)
    throw logged_error(
        "VerificaSODPSS - SOD Digest doesn't correspond to data");

  CASNTag &signature = temp3.Child(5, 04);

  ByteArray certRaw =
      SOD.mid(static_cast<int>(signerCert.startPos),
              static_cast<int>(signerCert.endPos - signerCert.startPos));

  VerifyDocumentSignerChain(certRaw);

  ByteDynArray pubKeyData, issuerBa, serialBa;
  GetPublicKeyFromCert(certRaw.data(), certRaw.size(), pubKeyData, issuerBa,
                       serialBa);

  CASNParser pubKeyParser;
  pubKeyParser.Parse(pubKeyData);
  CASNTag &pubKey = asnPath(pubKeyParser, {0, 1});

  ByteArray content = asnBitStringContent(pubKey.content);

  CASNParser pubKeyParser2;
  pubKeyParser2.Parse(content);
  CASNTag &pubKey2 = asnRoot(pubKeyParser2);

  ByteArray mod = asnUnsignedInt(pubKey2.Child(0, 02).content);
  ByteArray exp = asnUnsignedInt(pubKey2.Child(1, 02).content);

  ByteArray signatureData = signature.content;

  CRSA rsa(mod, exp);

  ByteArray toSign = SOD.mid(
      static_cast<int>(signerInfo.tags[0]->startPos),
      static_cast<int>(signerInfo.tags[signerInfo.tags.size() - 1]->endPos -
                       signerInfo.tags[0]->startPos));

  ByteDynArray toSignBa(toSign.getASN1Tag(0x31));
  ByteArray ba(toSignBa.data(), toSignBa.size());

  bool result = rsa.RSA_PSS(signatureData, ba);

  if (!result) {
    throw logged_error("VerificaSODPSS - SOD Sign not valid");
  }

  requireSignerIdentity(SOD, issuerName, signerSerial, issuerBa, serialBa);

  VerifyLdsSecurityObject(
      ttData.mid(signedData.startPos, signedData.endPos - signedData.startPos),
      1, VarToByteArray(OID_SHA512), hashSet);
}

void IAS::VerificaSOD(const ByteArray &SOD,
                      const std::map<uint8_t, ByteDynArray> &hashSet) {
  CASNParser parser;
  parser.Parse(SOD);

  std::string dump;
  dumpHexData(SOD, dump);

  CASNTag &SODTag = asnRoot(parser);

  CASNTag &temp = SODTag.Child(0, 0x30);
  uint8_t OID[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};

  temp.Child(0, 06).Verify(VarToByteArray(OID));
  uint8_t val3 = 3;
  CASNTag &temp2 = temp.Child(1, 0xA0).Child(0, 0x30);
  temp2.Child(0, 2).Verify(VarToByteArray(val3));

  uint8_t OID_SH256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
  temp2.Child(1, 0x31).Child(0, 0x30).Child(0, 6).Verify(
      VarToByteArray(OID_SH256));

  uint8_t OID3[] = {0x67, 0x81, 0x08, 0x01, 0x01, 0x01};
  temp2.Child(2, 0x30).Child(0, 06).Verify(VarToByteArray(OID3));
  ByteArray ttData = temp2.Child(2, 0x30).Child(1, 0xA0).Child(0, 04).content;
  CASNParser ttParser;
  ttParser.Parse(ttData);
  CASNTag &signedData = asnRoot(ttParser);
  signedData.CheckTag(0x30);

  CASNTag &signerCert = temp2.Child(3, 0xA0).Child(0, 0x30);

  CASNTag &temp3 = temp2.Child(4, 0x31).Child(0, 0x30);
  uint8_t val1 = 1;
  temp3.Child(0, 02).Verify(VarToByteArray(val1));
  CASNTag &issuerName = temp3.Child(1, 0x30).Child(0, 0x30);
  CASNTag &signerSerial = temp3.Child(1, 0x30).Child(1, 02);
  temp3.Child(2, 0x30).Child(0, 06).Verify(VarToByteArray(OID_SH256));

  CASNTag &signerInfo = temp3.Child(3, 0xA0);

  uint8_t OID4[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03};
  signerInfo.Child(0, 0x30).Child(0, 06).Verify(VarToByteArray(OID4));
  uint8_t OID5[] = {0x67, 0x81, 0x08, 0x01, 0x01, 0x01};
  signerInfo.Child(0, 0x30).Child(1, 0x31).Child(0, 06).Verify(
      VarToByteArray(OID5));
  uint8_t OID6[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
  signerInfo.Child(1, 0x30).Child(0, 06).Verify(VarToByteArray(OID6));
  CASNTag &digest =
      temp3.Child(3, 0xA0).Child(1, 0x30).Child(1, 0x31).Child(0, 04);

  uint8_t OID_RSAwithSHA256[] = {0x2A, 0x86, 0x48, 0x86, 0xF7,
                                 0x0D, 0x01, 0x01, 0x0b};
  uint8_t OID_RSAwithSHA1[] = {0x2a, 0x86, 0x48, 0x86, 0xf7,
                               0x0d, 0x01, 0x01, 0x05};
  auto &digestAlgo = temp3.Child(4, 0x30).Child(0, 06).content;
  // Older Gemalto CIEs carry a Document Signer signature made with
  // RSA/SHA-1 over SHA-256 signed attributes. Those cards cannot be
  // re-issued in the field and the official middleware accepts them.
  const bool isSHA1 = digestAlgo == VarToByteArray(OID_RSAwithSHA1);
  if (!isSHA1 && digestAlgo != VarToByteArray(OID_RSAwithSHA256))
    throw logged_error("VerificaSOD - Digest algorithm not valid");

  CASNTag &signature = temp3.Child(5, 04);

  ByteArray toHash =
      ttData.mid(static_cast<int>(signedData.startPos),
                 static_cast<int>(signedData.endPos - signedData.startPos));
  CSHA256 sha256;
  ByteDynArray calcDigest = sha256.Digest(toHash);
  if (calcDigest != digest.content)
    throw logged_error("VerificaSOD - SOD digest does not match with data");

  ByteArray certRaw =
      SOD.mid(static_cast<int>(signerCert.startPos),
              static_cast<int>(signerCert.endPos - signerCert.startPos));

  VerifyDocumentSignerChain(certRaw);

  ByteDynArray pubKeyData, issuerBa, serialBa;
  GetPublicKeyFromCert(certRaw.data(), certRaw.size(), pubKeyData, issuerBa,
                       serialBa);

  CASNParser pubKeyParser;
  pubKeyParser.Parse(pubKeyData);
  CASNTag &pubKey = asnPath(pubKeyParser, {0, 1});

  ByteArray content = asnBitStringContent(pubKey.content);

  CASNParser pubKeyParser2;
  pubKeyParser2.Parse(content);
  CASNTag &pubKey2 = asnRoot(pubKeyParser2);

  ByteArray mod = asnUnsignedInt(pubKey2.Child(0, 02).content);
  ByteArray exp = asnUnsignedInt(pubKey2.Child(1, 02).content);

  ByteArray signatureData = signature.content;

  CRSA rsa(mod, exp);

  ByteDynArray decryptedSignature = rsa.RSA_PURE(signatureData);
  decryptedSignature = ByteDynArray(
      decryptedSignature.mid(RemovePaddingBT1(decryptedSignature)));

  ByteArray toSign = SOD.mid(
      static_cast<int>(signerInfo.tags[0]->startPos),
      static_cast<int>(signerInfo.tags[signerInfo.tags.size() - 1]->endPos -
                       signerInfo.tags[0]->startPos));

  ByteDynArray toSignBa = toSign.getASN1Tag(0x31);
  ByteArray ba(toSignBa.data(), toSignBa.size());

  ByteDynArray digestSignature;
  if (isSHA1) {
    decryptedSignature =
        ByteDynArray(decryptedSignature.mid(RemoveSha1(decryptedSignature)));
    digestSignature = CSHA1().Digest(ba);
  } else {
    decryptedSignature =
        ByteDynArray(decryptedSignature.mid(RemoveSha256(decryptedSignature)));
    digestSignature = CSHA256().Digest(ba);
  }
  if (digestSignature != decryptedSignature)
    throw logged_error("VerificaSOD - SOD sign not valid");

  requireSignerIdentity(SOD, issuerName, signerSerial, issuerBa, serialBa);

  VerifyLdsSecurityObject(
      ttData.mid(signedData.startPos, signedData.endPos - signedData.startPos),
      0, VarToByteArray(OID_SH256), hashSet);
}

#define DWL_MSGRESULT 0
