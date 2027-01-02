// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Zon0607

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <vector>
#include "fido/ctaphid.h"

using namespace skey::fido;

struct MockCtx {
  std::vector<std::vector<uint8_t>> tx;
  uint32_t rngVal = 0x12345678UL;
  int winkCount = 0;
  int cancelCount = 0;
  bool handleCbor = false;
};

static bool mockSend(const uint8_t pkt[CTAPHID_PACKET_SIZE], void* raw) {
  auto* ctx = static_cast<MockCtx*>(raw);
  ctx->tx.emplace_back(pkt, pkt + CTAPHID_PACKET_SIZE);
  return true;
}

static uint32_t mockRng(void* raw) {
  auto* ctx = static_cast<MockCtx*>(raw);
  uint32_t v = ctx->rngVal;
  ctx->rngVal += 0x01020304UL;
  return v;
}

static void mockWink(void* raw) {
  static_cast<MockCtx*>(raw)->winkCount++;
}

static void mockCancel(void* raw) {
  static_cast<MockCtx*>(raw)->cancelCount++;
}

static bool mockCbor(uint32_t, const uint8_t* req, size_t reqLen,
                     uint8_t* resp, size_t maxResp, size_t& outRespLen, void*) {
  if (reqLen == 0 || maxResp < 2) return false;
  resp[0] = 0x00; // CTAP2_OK
  resp[1] = req[0];
  outRespLen = 2;
  return true;
}

static void writeBe32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
  p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
  p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
  p[3] = static_cast<uint8_t>(v & 0xFF);
}

static uint32_t readBe32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8)  |
         static_cast<uint32_t>(p[3]);
}

static void sendFramed(CtapHid& dev, uint32_t cid, uint8_t cmd,
                       const std::vector<uint8_t>& payload, uint32_t nowMs) {
  uint8_t pkt[64] = {0};
  writeBe32(pkt, cid);
  pkt[4] = static_cast<uint8_t>(cmd | 0x80);
  pkt[5] = static_cast<uint8_t>((payload.size() >> 8) & 0xFF);
  pkt[6] = static_cast<uint8_t>(payload.size() & 0xFF);
  size_t off = payload.size() < 57 ? payload.size() : 57;
  if (off > 0) memcpy(pkt + 7, payload.data(), off);
  dev.onPacket(pkt, nowMs);

  uint8_t seq = 0;
  while (off < payload.size()) {
    memset(pkt, 0, sizeof(pkt));
    writeBe32(pkt, cid);
    pkt[4] = seq++;
    size_t chunk = (payload.size() - off) < 59 ? (payload.size() - off) : 59;
    memcpy(pkt + 5, payload.data() + off, chunk);
    dev.onPacket(pkt, nowMs);
    off += chunk;
  }
}

static std::vector<uint8_t> reassemble(const std::vector<std::vector<uint8_t>>& pkts,
                                       uint32_t& outCid, uint8_t& outCmd) {
  assert(!pkts.empty());
  const auto& first = pkts[0];
  assert(first.size() == 64);
  outCid = readBe32(first.data());
  assert((first[4] & 0x80) != 0);
  outCmd = static_cast<uint8_t>(first[4] & 0x7F);
  uint16_t total = static_cast<uint16_t>((first[5] << 8) | first[6]);
  std::vector<uint8_t> out;
  out.reserve(total);
  size_t initCopy = total < 57 ? total : 57;
  out.insert(out.end(), first.begin() + 7, first.begin() + 7 + static_cast<long>(initCopy));
  for (size_t i = 1; i < pkts.size(); ++i) {
    assert(pkts[i].size() == 64);
    assert(readBe32(pkts[i].data()) == outCid);
    assert(pkts[i][4] == static_cast<uint8_t>(i - 1));
    size_t rem = total - out.size();
    size_t copy = rem < 59 ? rem : 59;
    out.insert(out.end(), pkts[i].begin() + 5, pkts[i].begin() + 5 + static_cast<long>(copy));
  }
  assert(out.size() == total);
  return out;
}

static void assertSingleError(MockCtx& ctx, uint32_t expectedCid, uint8_t expectedErr) {
  uint32_t rcid = 0;
  uint8_t rcmd = 0;
  auto resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == expectedCid);
  assert(rcmd == CMD_ERROR);
  assert(resp.size() == 1 && resp[0] == expectedErr);
  ctx.tx.clear();
}

static void testInitAndCapabilities() {
  MockCtx ctx;
  CtapHidCallbacks cb{mockSend, mockRng, mockWink, mockCancel, nullptr, &ctx};
  CtapHid dev(cb);

  std::vector<uint8_t> nonce = {1, 2, 3, 4, 5, 6, 7, 8};
  sendFramed(dev, CTAPHID_BROADCAST_CID, CMD_INIT, nonce, 100);
  uint32_t rcid = 0;
  uint8_t rcmd = 0;
  auto resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == CTAPHID_BROADCAST_CID);
  assert(rcmd == CMD_INIT);
  assert(resp.size() == 17);
  assert(memcmp(resp.data(), nonce.data(), 8) == 0);
  uint32_t assignedCid = readBe32(resp.data() + 8);
  assert(assignedCid == 0x12345678UL);
  assert(resp[12] == CTAPHID_PROTO_VERSION);
  assert(resp[13] == 3 && resp[14] == 0 && resp[15] == 0);
  assert(resp[16] == (CAPFLAG_WINK | CAPFLAG_NMSG));
  ctx.tx.clear();

  // Bad INIT length
  sendFramed(dev, CTAPHID_BROADCAST_CID, CMD_INIT, {1, 2, 3}, 110);
  assertSingleError(ctx, CTAPHID_BROADCAST_CID, ERR_INVALID_LEN);

  // Non-INIT on broadcast CID
  sendFramed(dev, CTAPHID_BROADCAST_CID, CMD_PING, {0xAA}, 120);
  assertSingleError(ctx, CTAPHID_BROADCAST_CID, ERR_INVALID_CHANNEL);

  // CID 0 rejected
  sendFramed(dev, 0, CMD_INIT, nonce, 130);
  assertSingleError(ctx, 0, ERR_INVALID_CHANNEL);

  // With onCbor registered, CAPFLAG_CBOR must be set
  cb.onCbor = mockCbor;
  dev.setCallbacks(cb);
  sendFramed(dev, assignedCid, CMD_INIT, nonce, 140);
  resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == assignedCid);
  assert(readBe32(resp.data() + 8) == assignedCid);
  assert(resp[16] == (CAPFLAG_WINK | CAPFLAG_CBOR | CAPFLAG_NMSG));
  ctx.tx.clear();

  sendFramed(dev, assignedCid, CMD_CBOR, {0x04}, 150);
  resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcmd == CMD_CBOR && resp.size() == 2 && resp[0] == 0x00 && resp[1] == 0x04);
  ctx.tx.clear();
}

static void testPingSizes() {
  MockCtx ctx;
  CtapHid dev(CtapHidCallbacks{mockSend, mockRng, mockWink, mockCancel, nullptr, &ctx});
  const uint32_t cid = 0x11223344UL;
  const size_t sizes[] = {0, 1, 57, 58, 1000, 2048};

  for (size_t sz : sizes) {
    std::vector<uint8_t> payload(sz);
    for (size_t i = 0; i < sz; ++i) {
      payload[i] = static_cast<uint8_t>((i * 37 + 13) & 0xFF);
    }
    sendFramed(dev, cid, CMD_PING, payload, 200);
    uint32_t rcid = 0;
    uint8_t rcmd = 0;
    auto resp = reassemble(ctx.tx, rcid, rcmd);
    assert(rcid == cid);
    assert(rcmd == CMD_PING);
    assert(resp == payload);
    ctx.tx.clear();
  }

  // Payload > 2048 rejected immediately
  uint8_t overPkt[64] = {0};
  writeBe32(overPkt, cid);
  overPkt[4] = CMD_PING | 0x80;
  overPkt[5] = static_cast<uint8_t>((2049 >> 8) & 0xFF);
  overPkt[6] = static_cast<uint8_t>(2049 & 0xFF);
  dev.onPacket(overPkt, 210);
  assertSingleError(ctx, cid, ERR_INVALID_LEN);
}

static void testWinkMsgAndLock() {
  MockCtx ctx;
  CtapHid dev(CtapHidCallbacks{mockSend, mockRng, mockWink, mockCancel, nullptr, &ctx});
  const uint32_t cidA = 0x0000000AUL;
  const uint32_t cidB = 0x0000000BUL;

  sendFramed(dev, cidA, CMD_WINK, {}, 1000);
  uint32_t rcid = 0;
  uint8_t rcmd = 0;
  auto resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == cidA && rcmd == CMD_WINK && resp.empty());
  assert(ctx.winkCount == 1);
  ctx.tx.clear();

  sendFramed(dev, cidA, CMD_WINK, {1}, 1010);
  assertSingleError(ctx, cidA, ERR_INVALID_LEN);

  // CTAP1/MSG and unregistered CBOR rejected (pure FIDO2)
  sendFramed(dev, cidA, CMD_MSG, {0x00, 0x01}, 1020);
  assertSingleError(ctx, cidA, ERR_INVALID_CMD);
  sendFramed(dev, cidA, CMD_CBOR, {0x04}, 1030);
  assertSingleError(ctx, cidA, ERR_INVALID_CMD);

  // LOCK validation & enforcement
  sendFramed(dev, cidA, CMD_LOCK, {11}, 1040);
  assertSingleError(ctx, cidA, ERR_INVALID_PAR);

  sendFramed(dev, cidA, CMD_LOCK, {2}, 1000);
  resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == cidA && rcmd == CMD_LOCK && resp.empty());
  ctx.tx.clear();

  sendFramed(dev, cidB, CMD_PING, {0x42}, 1500);
  assertSingleError(ctx, cidB, ERR_CHANNEL_BUSY);

  // Lock expires after 2000ms
  dev.tick(3000);
  sendFramed(dev, cidB, CMD_PING, {0x42}, 3000);
  resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == cidB && rcmd == CMD_PING && resp.size() == 1 && resp[0] == 0x42);
  ctx.tx.clear();

  // Explicit unlock with sec=0
  sendFramed(dev, cidA, CMD_LOCK, {5}, 3100);
  ctx.tx.clear();
  sendFramed(dev, cidA, CMD_LOCK, {0}, 3200);
  ctx.tx.clear();
  sendFramed(dev, cidB, CMD_PING, {0x99}, 3300);
  resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == cidB && rcmd == CMD_PING && resp[0] == 0x99);
  ctx.tx.clear();
}

static void testMultiPacketErrorsResyncAndBusy() {
  MockCtx ctx;
  CtapHid dev(CtapHidCallbacks{mockSend, mockRng, mockWink, mockCancel, nullptr, &ctx});
  const uint32_t cidA = 0x10101010UL;
  const uint32_t cidB = 0x20202020UL;

  // Start a 100-byte PING on cidA
  uint8_t initPkt[64] = {0};
  writeBe32(initPkt, cidA);
  initPkt[4] = CMD_PING | 0x80;
  initPkt[5] = 0;
  initPkt[6] = 100;
  dev.onPacket(initPkt, 100);
  assert(dev.isReceiving());

  // Other CID gets ERR_CHANNEL_BUSY
  sendFramed(dev, cidB, CMD_PING, {1}, 110);
  assertSingleError(ctx, cidB, ERR_CHANNEL_BUSY);

  // Wrong seq aborts with ERR_INVALID_SEQ
  uint8_t badSeq[64] = {0};
  writeBe32(badSeq, cidA);
  badSeq[4] = 2;
  dev.onPacket(badSeq, 120);
  assertSingleError(ctx, cidA, ERR_INVALID_SEQ);
  assert(!dev.isReceiving());

  // Resync via INIT on same CID mid-transfer
  dev.onPacket(initPkt, 200);
  assert(dev.isReceiving());
  std::vector<uint8_t> nonce = {9, 8, 7, 6, 5, 4, 3, 2};
  sendFramed(dev, cidA, CMD_INIT, nonce, 220);
  assert(!dev.isReceiving());
  uint32_t rcid = 0;
  uint8_t rcmd = 0;
  auto resp = reassemble(ctx.tx, rcid, rcmd);
  assert(rcid == cidA && rcmd == CMD_INIT && readBe32(resp.data() + 8) == cidA);
  ctx.tx.clear();

  // Timeout mid-transfer -> ERR_MSG_TIMEOUT
  dev.onPacket(initPkt, 500);
  dev.tick(999);
  assert(ctx.tx.empty());
  dev.tick(1000);
  assertSingleError(ctx, cidA, ERR_MSG_TIMEOUT);
  assert(!dev.isReceiving());

  // CANCEL aborts mid-transfer with no reply
  dev.onPacket(initPkt, 1200);
  sendFramed(dev, cidA, CMD_CANCEL, {}, 1250);
  assert(!dev.isReceiving());
  assert(ctx.cancelCount == 1);
  assert(ctx.tx.empty());

  // Busy mode (Wi-Fi AP active) blocks requests but still permits CANCEL
  dev.setBusy(true);
  sendFramed(dev, cidA, CMD_PING, {1, 2}, 1300);
  assertSingleError(ctx, cidA, ERR_CHANNEL_BUSY);
  sendFramed(dev, cidA, CMD_CANCEL, {}, 1310);
  assert(ctx.cancelCount == 2);
  assert(ctx.tx.empty());
  dev.setBusy(false);

  // Wrap-around overflow test for timeout
  dev.onPacket(initPkt, 0xFFFFFF00UL);
  dev.tick(0x00000100UL); // elapsed = 512ms >= 500ms
  assertSingleError(ctx, cidA, ERR_MSG_TIMEOUT);
}

int main() {
  testInitAndCapabilities();
  testPingSizes();
  testWinkMsgAndLock();
  testMultiPacketErrorsResyncAndBusy();
  printf("ALL CTAPHID UNIT TESTS PASSED!\n");
  return 0;
}
