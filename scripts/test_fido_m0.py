#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Zon0607
"""SKey Pro v3.0 M0 — CTAPHID USB Dual-HID PoC Verification Script.

Discovers SKey Pro's FIDO2 CTAPHID interface (Usage Page 0xF1D0, Usage 0x01)
and validates CTAPHID_INIT, CTAPHID_WINK (triggers blue LED + vibrate on device),
and CTAPHID_PING across boundary payload sizes: 0, 1, 57, 58, 1000, 2048 bytes.

Install one of:
    pip install fido2
or:
    pip install hidapi
"""

import os
import struct
import sys
import time

FIDO_USAGE_PAGE = 0xF1D0
FIDO_USAGE = 0x01
BROADCAST_CID = 0xFFFFFFFF

CMD_PING = 0x01
CMD_INIT = 0x06
CMD_WINK = 0x08
CMD_CBOR = 0x10
CMD_ERROR = 0x3F

CAPFLAG_WINK = 0x01
CAPFLAG_CBOR = 0x04
CAPFLAG_NMSG = 0x08

PING_SIZES = [0, 1, 57, 58, 1000, 2048]


def _make_packets(cid: int, cmd: int, payload: bytes) -> list[bytes]:
    pkts = []
    head = payload[:57]
    pkt = struct.pack(">IBH", cid, cmd | 0x80, len(payload)) + head
    pkt = pkt.ljust(64, b"\x00")
    pkts.append(pkt)
    offset = 57
    seq = 0
    while offset < len(payload):
        chunk = payload[offset : offset + 59]
        cont = struct.pack(">IB", cid, seq) + chunk
        cont = cont.ljust(64, b"\x00")
        pkts.append(cont)
        offset += 59
        seq += 1
    return pkts


def _transact(write_fn, read_fn, cid: int, cmd: int, payload: bytes, timeout: float = 2.0):
    for pkt in _make_packets(cid, cmd, payload):
        write_fn(pkt)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pkt = read_fn(64, 200)
        if not pkt:
            continue
        if len(pkt) != 64:
            raise AssertionError(f"Expected 64-byte CTAPHID packet, got {len(pkt)} bytes")
        rcid, rcmd_raw, total = struct.unpack(">IBH", pkt[:7])
        if rcid != cid:
            continue
        if (rcmd_raw & 0x80) == 0:
            raise AssertionError(f"Unexpected continuation frame: cmd=0x{rcmd_raw:02x}")
        rcmd = rcmd_raw & 0x7F
        data = bytearray(pkt[7 : 7 + min(total, 57)])
        seq = 0
        while len(data) < total:
            if time.monotonic() >= deadline:
                raise TimeoutError("Timed out waiting for CTAPHID continuation packet")
            cpkt = read_fn(64, 200)
            if not cpkt:
                continue
            if len(cpkt) != 64:
                raise AssertionError(f"Expected 64-byte continuation packet, got {len(cpkt)}")
            ccid, cseq = struct.unpack(">IB", cpkt[:5])
            if ccid != cid:
                continue
            if cseq != seq:
                raise AssertionError(f"Sequence mismatch: expected {seq}, got {cseq}")
            need = total - len(data)
            data.extend(cpkt[5 : 5 + min(need, 59)])
            seq += 1
        return rcmd, bytes(data)

    raise TimeoutError(f"Timed out waiting for CTAPHID response to cmd 0x{cmd:02x}")


def _open_with_fido2():
    from fido2.hid import CtapHidDevice

    devs = list(CtapHidDevice.list_devices())
    if not devs:
        return None
    for d in devs:
        desc = d.descriptor
        if desc.product_name and "SKey" in desc.product_name:
            return ("fido2", d, desc)
    return ("fido2", devs[0], devs[0].descriptor)


def _open_with_hidapi():
    import hid

    candidates = [
        info for info in hid.enumerate()
        if info.get("usage_page") == FIDO_USAGE_PAGE and info.get("usage") == FIDO_USAGE
    ]
    if not candidates:
        return None
    chosen = next((c for c in candidates if "SKey" in (c.get("product_string") or "")), candidates[0])
    dev = hid.device()
    dev.open_path(chosen["path"])
    return ("hidapi", dev, chosen)


def _run_tests(write_fn, read_fn, info_str: str):
    print(f"Target device: {info_str}")

    # 1. CTAPHID_INIT
    nonce = os.urandom(8)
    rcmd, resp = _transact(write_fn, read_fn, BROADCAST_CID, CMD_INIT, nonce)
    assert rcmd == CMD_INIT, f"INIT failed with cmd=0x{rcmd:02x} resp={resp.hex()}"
    assert len(resp) == 17, f"INIT response expected 17 bytes, got {len(resp)}"
    assert resp[:8] == nonce, "INIT nonce mismatch"
    cid = struct.unpack(">I", resp[8:12])[0]
    proto_ver, major, minor, build, caps = resp[12:17]
    print(
        f"[PASS] CTAPHID_INIT cid=0x{cid:08x} proto=v{proto_ver} "
        f"fw={major}.{minor}.{build} caps=0x{caps:02x} "
        f"(WINK={bool(caps & CAPFLAG_WINK)}, CBOR={bool(caps & CAPFLAG_CBOR)}, NMSG={bool(caps & CAPFLAG_NMSG)})"
    )
    assert cid not in (0, BROADCAST_CID), f"Invalid assigned CID: 0x{cid:08x}"
    assert caps & CAPFLAG_NMSG, "Expected CAPFLAG_NMSG for pure FIDO2 device"

    # 2. CTAPHID_WINK
    rcmd, resp = _transact(write_fn, read_fn, cid, CMD_WINK, b"")
    assert rcmd == CMD_WINK and resp == b"", f"WINK failed: cmd=0x{rcmd:02x} resp={resp.hex()}"
    print("[PASS] CTAPHID_WINK (check SKey blue LED flash + vibrate)")

    # 3. CTAPHID_PING boundary sizes
    for sz in PING_SIZES:
        payload = os.urandom(sz)
        t0 = time.monotonic()
        rcmd, resp = _transact(write_fn, read_fn, cid, CMD_PING, payload, timeout=3.0)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert rcmd == CMD_PING, f"PING({sz}) failed: cmd=0x{rcmd:02x} resp={resp.hex()}"
        assert resp == payload, f"PING({sz}) payload mismatch"
        print(f"[PASS] CTAPHID_PING {sz:4d} bytes ({elapsed_ms:5.1f} ms)")

    # 4. CTAPHID_CBOR(0x04 authenticatorGetInfo) if supported
    if caps & CAPFLAG_CBOR:
        rcmd, resp = _transact(write_fn, read_fn, cid, CMD_CBOR, b"\x04")
        assert rcmd == CMD_CBOR and len(resp) > 1 and resp[0] == 0x00, (
            f"GetInfo failed: cmd=0x{rcmd:02x} status=0x{resp[0] if resp else -1:02x}"
        )
        print(f"[PASS] CTAP2 GetInfo ({len(resp) - 1} bytes CBOR): {resp[1:].hex()[:64]}...")

    print("\nALL M0/M1 CTAPHID HARDWARE TESTS PASSED!")


def main() -> int:
    # Prefer hidapi for raw 64-byte frame verification; fall back to python-fido2
    opened = None
    try:
        opened = _open_with_hidapi()
    except ImportError:
        pass

    if opened is None:
        try:
            opened = _open_with_fido2()
        except ImportError:
            print("ERROR: Install either 'hidapi' or 'fido2': pip install hidapi fido2", file=sys.stderr)
            return 2

    if opened is None:
        print("ERROR: No FIDO2 CTAPHID (0xF1D0) device found.", file=sys.stderr)
        print("Note (Linux): ensure /dev/hidraw* udev rule or sudo permission is configured.", file=sys.stderr)
        return 1

    backend, dev, meta = opened
    if backend == "hidapi":
        def write_fn(pkt: bytes):
            # hidapi expects a leading 0x00 Report ID byte for report-ID-less interfaces
            n = dev.write(b"\x00" + pkt)
            if n < 0:
                raise IOError("hidapi write failed")

        def read_fn(size: int, timeout_ms: int) -> bytes:
            data = dev.read(size, timeout_ms)
            return bytes(data) if data else b""

        info = f"{meta.get('product_string', 'Unknown')} ({meta.get('vendor_id', 0):04x}:{meta.get('product_id', 0):04x}) [hidapi]"
        try:
            _run_tests(write_fn, read_fn, info)
        finally:
            dev.close()
    else:
        # python-fido2 CtapHidDevice uses .call(cmd, data) directly over the 64B framing layer
        info = f"{meta.product_name or 'Unknown'} ({meta.vid:04x}:{meta.pid:04x}) [python-fido2]"
        print(f"Target device: {info}")
        try:
            nonce = os.urandom(8)
            resp = dev.call(CMD_INIT, nonce)
            assert len(resp) == 17 and resp[:8] == nonce
            proto_ver, major, minor, build, caps = resp[12:17]
            print(f"[PASS] CTAPHID_INIT proto=v{proto_ver} fw={major}.{minor}.{build} caps=0x{caps:02x}")
            resp = dev.call(CMD_WINK, b"")
            assert resp == b""
            print("[PASS] CTAPHID_WINK (check SKey blue LED flash + vibrate)")
            for sz in PING_SIZES:
                payload = os.urandom(sz)
                t0 = time.monotonic()
                resp = dev.call(CMD_PING, payload)
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                assert resp == payload
                print(f"[PASS] CTAPHID_PING {sz:4d} bytes ({elapsed_ms:5.1f} ms)")
            if caps & CAPFLAG_CBOR:
                from fido2.ctap2 import Ctap2
                c2 = Ctap2(dev)
                gi = c2.get_info()
                print(f"[PASS] CTAP2 GetInfo: versions={gi.versions} aaguid={gi.aaguid.hex()} options={gi.options}")
            print("\nALL M0/M1 CTAPHID HARDWARE TESTS PASSED!")
        finally:
            dev.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
