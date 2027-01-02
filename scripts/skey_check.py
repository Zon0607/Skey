#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Zon0607
"""SKey Pro v3.0 — PC-side USB / FIDO2 / WebUSB Diagnostic & QA Script.

Usage:
    # Default: 100% read-only health check (safe on daily keys)
    python3 scripts/skey_check.py

    # Full factory/test QA (writes & cleans up a temp test account)
    python3 scripts/skey_check.py --full --pin 1234

    # Offline self-test (no hardware required)
    python3 scripts/skey_check.py --selftest

Optional dependencies:
    pip install hidapi fido2 pyusb cryptography
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import sys
import time
from typing import Any

FIDO_USAGE_PAGE = 0xF1D0
FIDO_USAGE = 0x01
BROADCAST_CID = 0xFFFFFFFF

CMD_PING = 0x01
CMD_INIT = 0x06
CMD_WINK = 0x08
CMD_CBOR = 0x10

CAPFLAG_WINK = 0x01
CAPFLAG_CBOR = 0x04
CAPFLAG_NMSG = 0x08

CTAP2_CMD_GET_INFO = 0x04
CTAP2_CMD_CLIENT_PIN = 0x06
PIN_CMD_GET_RETRIES = 0x01
PIN_CMD_GET_KEY_AGREEMENT = 0x02

PING_SIZES = [0, 1, 57, 58, 1000, 2048]
DEFAULT_VIDS = {0x303A}
DEFAULT_PIDS = {0x40A1, 0x40A2, 0x1001, 0x0002}

QA_LABEL = "__SKEY_QA_TEST__"
QA_USER = "qa@skey.local"
QA_PASS = "Qa!234567890"
QA_TOTP = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238 test vector (12345678901234567890)
BACKUP_AAD = b"SKeyBackup-v3"
BACKUP_ITERS = 600_000


class Results:
    def __init__(self) -> None:
        self.passed = 0
        self.warned = 0
        self.failed = 0
        self.skipped = 0

    def ok(self, msg: str) -> None:
        self.passed += 1
        print(f"[PASS] {msg}")

    def warn(self, msg: str) -> None:
        self.warned += 1
        print(f"[WARN] {msg}")

    def fail(self, msg: str) -> None:
        self.failed += 1
        print(f"[FAIL] {msg}")

    def skip(self, msg: str) -> None:
        self.skipped += 1
        print(f"[SKIP] {msg}")

    def summary(self, fail_on_skip: bool = False) -> int:
        print(
            f"\nSummary: {self.passed} passed, {self.warned} warned, "
            f"{self.failed} failed, {self.skipped} skipped"
        )
        return 1 if (self.failed or (fail_on_skip and self.skipped)) else 0


# ============================================================
# Strict CTAP2 Canonical CBOR decoder (zero external deps)
# ============================================================
def _cbor_read_head(buf: bytes, pos: int) -> tuple[int, int, int]:
    if pos >= len(buf):
        raise ValueError("Truncated CBOR header")
    ib = buf[pos]
    pos += 1
    major = (ib >> 5) & 0x07
    ai = ib & 0x1F
    if ai >= 28:
        raise ValueError(f"Non-canonical/indefinite additional info {ai} at offset {pos - 1}")
    if ai < 24:
        return major, ai, pos
    width = 1 << (ai - 24)
    if pos + width > len(buf):
        raise ValueError("Truncated CBOR integer argument")
    val = int.from_bytes(buf[pos : pos + width], "big")
    min_val = {1: 24, 2: 0x100, 4: 0x10000, 8: 0x100000000}[width]
    if val < min_val:
        raise ValueError(f"Non-minimal CBOR integer encoding: {val}")
    return major, val, pos + width


def decode_canonical_cbor(buf: bytes, pos: int = 0) -> tuple[Any, int]:
    major, arg, pos = _cbor_read_head(buf, pos)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major == 2:
        if pos + arg > len(buf):
            raise ValueError("Truncated CBOR byte string")
        return buf[pos : pos + arg], pos + arg
    if major == 3:
        if pos + arg > len(buf):
            raise ValueError("Truncated CBOR text string")
        return buf[pos : pos + arg].decode("utf-8"), pos + arg
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = decode_canonical_cbor(buf, pos)
            items.append(item)
        return items, pos
    if major == 5:
        out: dict[Any, Any] = {}
        prev_key_raw: bytes | None = None
        for _ in range(arg):
            k_start = pos
            key, pos = decode_canonical_cbor(buf, pos)
            k_raw = buf[k_start:pos]
            if prev_key_raw is not None:
                if (len(k_raw), k_raw) <= (len(prev_key_raw), prev_key_raw):
                    raise ValueError(
                        f"Non-canonical CTAP2 map key order: {prev_key_raw.hex()} before {k_raw.hex()}"
                    )
            prev_key_raw = k_raw
            val, pos = decode_canonical_cbor(buf, pos)
            out[key] = val
        return out, pos
    if major == 7:
        if arg == 20:
            return False, pos
        if arg == 21:
            return True, pos
        if arg == 22:
            return None, pos
        raise ValueError(f"Unexpected CBOR simple value {arg}")
    raise ValueError(f"Unexpected CBOR major type {major}")


def parse_canonical_cbor(buf: bytes) -> Any:
    obj, end = decode_canonical_cbor(buf, 0)
    if end != len(buf):
        raise ValueError(f"Trailing CBOR bytes: {len(buf) - end}")
    return obj


# ============================================================
# .skeybak v3 Envelope Encrypt/Decrypt (matches web/skey-web.html)
# ============================================================
def encrypt_backup_envelope(payload: dict[str, Any], password: str, iters: int = BACKUP_ITERS) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt = os.urandom(16)
    iv = os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
    pt = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(key).encrypt(iv, pt, BACKUP_AAD)
    return {
        "format": "skey-backup-v3",
        "kdf": "PBKDF2-SHA256",
        "iters": iters,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_backup_envelope(env: dict[str, Any], password: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if env.get("format") != "skey-backup-v3":
        raise ValueError("Invalid backup format")
    iters = int(env.get("iters", BACKUP_ITERS))
    if iters < 10_000 or iters > 2_000_000:
        raise ValueError("Invalid KDF iterations")
    salt = base64.b64decode(env["salt"])
    iv = base64.b64decode(env["iv"])
    ct = base64.b64decode(env["ct"])
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
    pt = AESGCM(key).decrypt(iv, ct, BACKUP_AAD)
    return json.loads(pt.decode("utf-8"))


# ============================================================
# CTAPHID 64-byte framing helpers
# ============================================================
def _make_packets(cid: int, cmd: int, payload: bytes) -> list[bytes]:
    pkts = [struct.pack(">IBH", cid, cmd | 0x80, len(payload)) + payload[:57]]
    pkts[0] = pkts[0].ljust(64, b"\x00")
    offset = 57
    seq = 0
    while offset < len(payload):
        chunk = payload[offset : offset + 59]
        pkts.append((struct.pack(">IB", cid, seq) + chunk).ljust(64, b"\x00"))
        offset += 59
        seq += 1
    return pkts


def _hid_transact(write_fn, read_fn, cid: int, cmd: int, payload: bytes, timeout: float = 3.0) -> tuple[int, bytes]:
    for pkt in _make_packets(cid, cmd, payload):
        write_fn(pkt)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pkt = read_fn(64, 200)
        if not pkt:
            continue
        if len(pkt) != 64:
            raise AssertionError(f"Expected 64B CTAPHID packet, got {len(pkt)}B")
        rcid, rcmd_raw, total = struct.unpack(">IBH", pkt[:7])
        if rcid != cid:
            continue
        if (rcmd_raw & 0x80) == 0:
            raise AssertionError(f"Unexpected continuation frame: 0x{rcmd_raw:02x}")
        data = bytearray(pkt[7 : 7 + min(total, 57)])
        seq = 0
        while len(data) < total:
            if time.monotonic() >= deadline:
                raise TimeoutError("Timed out waiting for CTAPHID continuation packet")
            cpkt = read_fn(64, 200)
            if not cpkt:
                continue
            ccid, cseq = struct.unpack(">IB", cpkt[:5])
            if ccid != cid:
                continue
            if cseq != seq:
                raise AssertionError(f"CTAPHID seq mismatch: expected {seq}, got {cseq}")
            data.extend(cpkt[5 : 5 + min(total - len(data), 59)])
            seq += 1
        return rcmd_raw & 0x7F, bytes(data)
    raise TimeoutError(f"Timed out waiting for CTAPHID response to 0x{cmd:02x}")


# ============================================================
# Check 1: USB composite descriptor audit (pyusb)
# ============================================================
def _find_usb_device(usb_core, usb_util, vid_filter: int | None, pid_filter: int | None):
    devs = list(usb_core.find(find_all=True))
    fallback = None
    for d in devs:
        if vid_filter is not None and d.idVendor != vid_filter:
            continue
        if pid_filter is not None and d.idProduct != pid_filter:
            continue
        prod = ""
        try:
            if d.iProduct:
                prod = usb_util.get_string(d, d.iProduct) or ""
        except Exception:
            prod = ""
        if "SKey" in prod:
            return d, prod
        if d.idVendor in DEFAULT_VIDS and d.idProduct in DEFAULT_PIDS and fallback is None:
            fallback = (d, prod or "Unknown")
    return fallback if fallback else (None, "")


def check_usb_descriptors(res: Results, vid: int | None, pid: int | None):
    try:
        import usb.core
        import usb.util
    except ImportError:
        res.skip("USB descriptor audit & WebUSB (install: pip install pyusb)")
        return None, None

    try:
        dev, prod = _find_usb_device(usb_core=usb.core, usb_util=usb.util, vid_filter=vid, pid_filter=pid)
    except Exception as e:
        res.warn(f"USB enumeration failed ({e}); check libusb/udev rules")
        return None, None

    if dev is None:
        res.fail("No SKey USB device found via pyusb")
        return None, None

    try:
        cfg = dev.get_active_configuration()
    except Exception as e:
        res.fail(f"Cannot read active USB configuration for {prod}: {e}")
        return None, None

    itf_summary = []
    vendor_info = None
    for itf in cfg:
        eps = [(ep.bEndpointAddress, usb.util.endpoint_direction(ep.bEndpointAddress)) for ep in itf]
        itf_summary.append((itf.bInterfaceNumber, itf.bInterfaceClass, itf.bInterfaceProtocol, len(eps)))
        if itf.bInterfaceClass == 0xFF and vendor_info is None:
            ep_in = usb.util.find_descriptor(
                itf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN
            )
            ep_out = usb.util.find_descriptor(
                itf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT
            )
            if ep_in is not None and ep_out is not None:
                vendor_info = (itf.bInterfaceNumber, ep_in.bEndpointAddress, ep_out.bEndpointAddress)

    classes = [(num, cls, proto) for (num, cls, proto, _) in itf_summary]
    if len(classes) == 3 and classes[0][1] == 0x03 and classes[1][1] == 0xFF and classes[2][1] == 0x03:
        res.ok(f"USB Hybrid descriptor OK ({prod} {dev.idVendor:04x}:{dev.idProduct:04x}): IF0=HID, IF1=Vendor, IF2=FIDO")
    elif len(classes) == 2 and classes[0][1] == 0xFF and classes[1][1] == 0x03:
        res.ok(f"USB FIDO-Only descriptor OK ({prod} {dev.idVendor:04x}:{dev.idProduct:04x}): IF0=Vendor, IF1=FIDO")
    else:
        res.fail(f"Unexpected USB interface layout for {prod}: {classes}")

    if vendor_info is None:
        res.fail("WebUSB Vendor (0xFF) interface with bulk IN/OUT endpoints missing")
    return dev, vendor_info


# ============================================================
# Check 2 & 3: CTAPHID + CTAP2.1 GetInfo + Read-Only ClientPIN
# ============================================================
def _validate_get_info(res: Results, raw_cbor: bytes) -> None:
    gi = parse_canonical_cbor(raw_cbor)
    if not isinstance(gi, dict):
        res.fail("GetInfo response is not a CBOR map")
        return
    versions = gi.get(1, [])
    exts = gi.get(2, [])
    opts = gi.get(4, {})
    protos = gi.get(6, [])
    min_pin = gi.get(13)
    rem_rk = gi.get(20)

    if "FIDO_2_1" not in versions:
        res.fail(f"GetInfo missing FIDO_2_1 version: {versions}")
        return
    if "credProtect" not in exts or "hmac-secret" not in exts:
        res.fail(f"GetInfo missing expected extensions: {exts}")
        return
    if opts.get("rk") is not True or opts.get("up") is not True or opts.get("plat") is not False or opts.get("credMgmt") is not True:
        res.fail(f"GetInfo unexpected options: {opts}")
        return
    if protos != [2, 1] or min_pin != 4:
        res.fail(f"GetInfo unexpected PIN params: protocols={protos}, minPINLength={min_pin}")
        return
    res.ok(
        f"CTAP2.1 GetInfo canonical OK (clientPin={opts.get('clientPin')}, "
        f"exts={exts}, remainingRK={rem_rk})"
    )


def _validate_client_pin_readonly(res: Results, cbor_call) -> None:
    # 0x01 getRetries
    resp = cbor_call(bytes([CTAP2_CMD_CLIENT_PIN, 0xA2, 0x01, 0x02, 0x02, PIN_CMD_GET_RETRIES]))
    if not resp or resp[0] != 0x00:
        res.fail(f"ClientPIN getRetries failed: status=0x{resp[0]:02x}" if resp else "Empty getRetries response")
        return
    rm = parse_canonical_cbor(resp[1:])
    retries = rm.get(3)
    pwr_blocked = rm.get(4, False)
    if not isinstance(retries, int) or retries < 0 or retries > 8:
        res.fail(f"ClientPIN getRetries invalid value: {rm}")
        return
    res.ok(f"ClientPIN getRetries OK (retries={retries}/8, powerCycleBlocked={pwr_blocked})")

    # 0x02 getKeyAgreement (Protocol 2)
    resp = cbor_call(bytes([CTAP2_CMD_CLIENT_PIN, 0xA2, 0x01, 0x02, 0x02, PIN_CMD_GET_KEY_AGREEMENT]))
    if not resp or resp[0] != 0x00:
        res.fail(f"ClientPIN getKeyAgreement failed: status=0x{resp[0]:02x}" if resp else "Empty getKeyAgreement response")
        return
    km = parse_canonical_cbor(resp[1:])
    cose = km.get(1, {})
    if cose.get(1) != 2 or cose.get(3) != -25 or cose.get(-1) != 1 or len(cose.get(-2, b"")) != 32 or len(cose.get(-3, b"")) != 32:
        res.fail(f"ClientPIN getKeyAgreement invalid COSE P-256 key: {cose}")
        return
    res.ok("ClientPIN getKeyAgreement OK (valid canonical COSE P-256 key)")


def _is_windows_non_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() == 0
    except Exception:
        return False


def check_fido_hid(res: Results) -> None:
    backend = None
    try:
        import hid  # noqa: F401
        backend = "hidapi"
    except ImportError:
        try:
            from fido2.hid import CtapHidDevice  # noqa: F401
            backend = "fido2"
        except ImportError:
            res.skip("CTAPHID / CTAP2 checks (install: pip install hidapi  or  pip install fido2)")
            return

    if backend == "hidapi":
        import hid
        candidates = [
            info for info in hid.enumerate()
            if info.get("usage_page") == FIDO_USAGE_PAGE and info.get("usage") == FIDO_USAGE
        ]
        if not candidates:
            if _is_windows_non_admin():
                res.skip("CTAPHID / CTAP2 raw HID (0xF1D0) requires Administrator privileges on Windows 10/11; re-run in an elevated terminal")
            else:
                res.fail("No FIDO2 CTAPHID (0xF1D0) interface found via hidapi")
            return
        chosen = next((c for c in candidates if "SKey" in (c.get("product_string") or "")), candidates[0])
        dev = hid.device()
        try:
            dev.open_path(chosen["path"])
        except Exception as e:
            res.fail(f"Failed to open FIDO2 hidraw device ({e}); on Linux install udev/99-skey-fido.rules")
            return
        try:
            def wfn(pkt: bytes) -> None:
                if dev.write(b"\x00" + pkt) < 0:
                    raise IOError("hidapi write failed")

            def rfn(sz: int, to_ms: int) -> bytes:
                data = dev.read(sz, to_ms)
                return bytes(data) if data else b""

            nonce = os.urandom(8)
            rcmd, resp = _hid_transact(wfn, rfn, BROADCAST_CID, CMD_INIT, nonce)
            assert rcmd == CMD_INIT and len(resp) == 17 and resp[:8] == nonce
            cid = struct.unpack(">I", resp[8:12])[0]
            proto, maj, minr, bld, caps = resp[12:17]
            if not (caps & (CAPFLAG_WINK | CAPFLAG_CBOR | CAPFLAG_NMSG)) == (CAPFLAG_WINK | CAPFLAG_CBOR | CAPFLAG_NMSG):
                res.fail(f"CTAPHID_INIT unexpected caps: 0x{caps:02x}")
                return
            res.ok(f"CTAPHID_INIT OK (cid=0x{cid:08x}, proto=v{proto}, fw={maj}.{minr}.{bld}, caps=0x{caps:02x})")

            rcmd, resp = _hid_transact(wfn, rfn, cid, CMD_WINK, b"")
            if rcmd != CMD_WINK or resp != b"":
                res.fail("CTAPHID_WINK failed")
                return
            res.ok("CTAPHID_WINK OK")

            for sz in PING_SIZES:
                payload = os.urandom(sz)
                rcmd, resp = _hid_transact(wfn, rfn, cid, CMD_PING, payload)
                if rcmd != CMD_PING or resp != payload:
                    res.fail(f"CTAPHID_PING({sz}) mismatch")
                    return
            res.ok(f"CTAPHID_PING boundaries OK ({PING_SIZES})")

            def cbor_call(req: bytes) -> bytes:
                rc, data = _hid_transact(wfn, rfn, cid, CMD_CBOR, req)
                if rc != CMD_CBOR:
                    raise RuntimeError(f"Expected CMD_CBOR, got 0x{rc:02x}")
                return data

            gi_resp = cbor_call(bytes([CTAP2_CMD_GET_INFO]))
            if not gi_resp or gi_resp[0] != 0x00:
                res.fail(f"CTAP2 GetInfo failed: {gi_resp.hex()}")
                return
            _validate_get_info(res, gi_resp[1:])
            _validate_client_pin_readonly(res, cbor_call)
        except Exception as e:
            res.fail(f"CTAPHID/CTAP2 error: {e}")
        finally:
            dev.close()
    else:
        from fido2.hid import CtapHidDevice
        devs = list(CtapHidDevice.list_devices())
        if not devs:
            if _is_windows_non_admin():
                res.skip("CTAPHID / CTAP2 raw HID (0xF1D0) requires Administrator privileges on Windows 10/11; re-run in an elevated terminal")
            else:
                res.fail("No FIDO2 CTAPHID (0xF1D0) device found via python-fido2")
            return
        dev = next((d for d in devs if d.descriptor.product_name and "SKey" in d.descriptor.product_name), devs[0])
        try:
            nonce = os.urandom(8)
            resp = dev.call(CMD_INIT, nonce)
            assert len(resp) == 17 and resp[:8] == nonce
            proto, maj, minr, bld, caps = resp[12:17]
            res.ok(f"CTAPHID_INIT OK (proto=v{proto}, fw={maj}.{minr}.{bld}, caps=0x{caps:02x}) [fido2]")
            assert dev.call(CMD_WINK, b"") == b""
            res.ok("CTAPHID_WINK OK")
            for sz in PING_SIZES:
                payload = os.urandom(sz)
                assert dev.call(CMD_PING, payload) == payload
            res.ok(f"CTAPHID_PING boundaries OK ({PING_SIZES})")
            gi_resp = dev.call(CMD_CBOR, bytes([CTAP2_CMD_GET_INFO]))
            assert gi_resp and gi_resp[0] == 0x00
            _validate_get_info(res, gi_resp[1:])
            _validate_client_pin_readonly(res, lambda req: dev.call(CMD_CBOR, req))
        except Exception as e:
            res.fail(f"CTAPHID/CTAP2 error: {e}")
        finally:
            dev.close()


# ============================================================
# Check 4: WebUSB Vendor NDJSON Client & Optional --full QA
# ============================================================
class WebUsbClient:
    def __init__(self, dev, itf_num: int, ep_in: int, ep_out: int) -> None:
        import usb.util

        self._usb_util = usb.util
        self.dev = dev
        self.itf_num = itf_num
        self.ep_in = ep_in
        self.ep_out = ep_out
        self.rx_buf = b""
        self.token = ""
        self._detached = False
        try:
            if dev.is_kernel_driver_active(itf_num):
                dev.detach_kernel_driver(itf_num)
                self._detached = True
        except Exception:
            pass
        usb.util.claim_interface(dev, itf_num)

    def close(self) -> None:
        try:
            self._usb_util.release_interface(self.dev, self.itf_num)
        except Exception:
            pass
        if self._detached:
            try:
                self.dev.attach_kernel_driver(self.itf_num)
            except Exception:
                pass

    def rpc(self, payload: dict[str, Any], timeout_ms: int = 5000) -> dict[str, Any]:
        msg = dict(payload)
        if self.token and "tok" not in msg:
            msg["tok"] = self.token
        raw = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        for off in range(0, len(raw), 64):
            self.dev.write(self.ep_out, raw[off : off + 64], timeout=timeout_ms)
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline:
            if b"\n" in self.rx_buf:
                line, self.rx_buf = self.rx_buf.split(b"\n", 1)
                line = line.strip()
                if line:
                    return json.loads(line.decode("utf-8"))
            try:
                chunk = bytes(self.dev.read(self.ep_in, 64, timeout=250))
                if chunk:
                    self.rx_buf += chunk
            except Exception as e:
                if "timed out" in str(e).lower() or "errno 110" in str(e).lower():
                    continue
                raise
        raise TimeoutError(f"WebUSB RPC timeout for cmd={payload.get('cmd')}")


def check_webusb(res: Results, dev, vendor_info, full_mode: bool, pin: str | None, interactive: bool = False) -> None:
    if dev is None or vendor_info is None:
        res.skip("WebUSB Vendor RPC checks (no pyusb vendor interface)")
        return

    itf_num, ep_in, ep_out = vendor_info
    client = None
    temp_acc_id = None
    try:
        client = WebUsbClient(dev, itf_num, ep_in, ep_out)
        info = client.rpc({"cmd": "info"})
        if not info.get("ok"):
            res.fail(f"WebUSB info failed: {info}")
            return
        post_ok = info.get("postOk")
        if post_ok is True:
            res.ok(
                f"WebUSB info + POST OK (fw={info.get('fw')}, usbMode={info.get('usbMode')}, "
                f"locked={info.get('locked')}, postOk=True)"
            )
        elif post_ok is False:
            res.fail(f"Device reported Crypto POST failure: {info}")
        else:
            res.warn(f"WebUSB info OK (fw={info.get('fw')}), firmware predates postOk field")

        if not full_mode:
            return
        if not pin:
            res.skip("WebUSB --full QA checks (provide --pin <4CHAR>)")
            return

        auth = client.rpc({"cmd": "auth", "pin": pin})
        if not auth.get("ok"):
            res.fail(f"WebUSB auth failed: {auth}")
            return
        client.token = auth["tok"]
        res.ok(f"WebUSB auth OK (synced={auth.get('synced')}, tz={auth.get('tz')})")

        # DS3231 UTC time sync
        now_ts = int(time.time())
        tz_min = int(round((time.localtime().tm_gmtoff) / 60))
        st = client.rpc({"cmd": "set_time", "t": now_ts, "tz": tz_min})
        if st.get("ok"):
            res.ok(f"DS3231 set_time OK (utc={now_ts}, tz={tz_min}m)")
        else:
            res.fail(f"DS3231 set_time failed: {st}")

        # Vault CRUD + whitespace-only TOTP preservation check
        add_r = client.rpc({"cmd": "add", "l": QA_LABEL, "u": QA_USER, "p": QA_PASS, "s": QA_TOTP})
        if not add_r.get("ok"):
            res.fail(f"Vault add failed: {add_r}")
            return
        temp_acc_id = add_r["id"]

        rev_pw = client.rpc({"cmd": "reveal", "id": temp_acc_id, "f": "pw"})
        rev_sc = client.rpc({"cmd": "reveal", "id": temp_acc_id, "f": "sc"})
        if rev_pw.get("val") != QA_PASS or rev_sc.get("val") != QA_TOTP:
            res.fail("Vault reveal mismatch after add")
            return

        upd_r = client.rpc({"cmd": "update", "id": temp_acc_id, "l": QA_LABEL, "u": QA_USER, "p": "", "s": "   "})
        rev_sc2 = client.rpc({"cmd": "reveal", "id": temp_acc_id, "f": "sc"})
        if not upd_r.get("ok") or rev_sc2.get("val") != QA_TOTP:
            res.fail("Vault update whitespace-only TOTP preservation failed")
            return
        res.ok("Vault CRUD + whitespace-only TOTP preservation OK")

        # FIDO info & backup read + local .skeybak round-trip
        fi = client.rpc({"cmd": "fido_info"})
        if not fi.get("ok"):
            res.fail(f"WebUSB fido_info failed: {fi}")
            return
        res.ok(
            f"WebUSB fido_info OK (pinSet={fi.get('pinSet')}, policy={fi.get('policy')}, "
            f"rk={fi.get('rkCount')}/{fi.get('rkMax')})"
        )

        bb = client.rpc({"cmd": "backup_begin", "pin": pin})
        if not bb.get("ok"):
            res.fail(f"backup_begin failed: {bb}")
            return
        try:
            import cryptography  # noqa: F401
            payload = {"format": "skey-backup-v3", "accounts": [], "fido": None}
            for i in range(int(bb.get("accCount", 0))):
                ar = client.rpc({"cmd": "backup_get_acc", "idx": i})
                if not ar.get("ok"):
                    raise RuntimeError(f"backup_get_acc({i}) failed: {ar}")
                payload["accounts"].append({"l": ar["l"], "u": ar["u"], "p": ar["p"], "s": ar["s"]})
            if bb.get("exportable"):
                if interactive:
                    print("[INFO] Press K3 on SKey within 30s to approve FIDO backup export...")
                    bf = client.rpc({"cmd": "backup_get_fido"}, timeout_ms=35000)
                    if not bf.get("ok"):
                        raise RuntimeError(f"backup_get_fido failed: {bf}")
                    payload["fido"] = {"msecret": bf["msecret"], "rkCount": bf["rkCount"]}
                else:
                    res.skip("backup_get_fido requires physical K3 confirmation (re-run with --interactive)")
            env = encrypt_backup_envelope(payload, "SKeyQaTest!123")
            dec = decrypt_backup_envelope(env, "SKeyQaTest!123")
            assert dec == payload
            res.ok(f"Backup export & .skeybak AES-GCM round-trip OK (accounts={len(payload['accounts'])}, exportable={bb.get('exportable')})")
        except ImportError:
            res.skip(".skeybak round-trip verification (install: pip install cryptography)")
    except Exception as e:
        res.fail(f"WebUSB error: {e}")
    finally:
        if client is not None:
            if temp_acc_id is not None:
                try:
                    dr = client.rpc({"cmd": "del", "id": temp_acc_id})
                    if not dr.get("ok"):
                        res.warn(f"Failed to delete temp QA account id={temp_acc_id}: {dr}")
                except Exception as e:
                    res.warn(f"Cleanup del failed for id={temp_acc_id}: {e}")
            if client.token:
                try:
                    client.rpc({"cmd": "logout"})
                except Exception:
                    pass
            client.close()


# ============================================================
# Offline Self-Test (--selftest)
# ============================================================
def run_selftest() -> int:
    res = Results()

    # 1. Canonical CBOR valid vector + non-canonical rejection
    # {"a": 1, "b": 2}
    valid = bytes.fromhex("a2616101616202")
    assert parse_canonical_cbor(valid) == {"a": 1, "b": 2}
    # Bad key order: {"b": 2, "a": 1}
    bad_order = bytes.fromhex("a2616202616101")
    try:
        parse_canonical_cbor(bad_order)
        res.fail("CBOR decoder failed to reject non-canonical key order")
    except ValueError:
        res.ok("Canonical CBOR decoder & key-order rejection OK")

    # 2. Non-minimal integer encoding rejection (uint 1 encoded with 1-byte arg 0x18 0x01)
    try:
        parse_canonical_cbor(bytes.fromhex("1801"))
        res.fail("CBOR decoder failed to reject non-minimal uint")
    except ValueError:
        res.ok("Canonical CBOR non-minimal integer rejection OK")

    # 3. .skeybak v3 envelope round-trip + tamper rejection
    try:
        sample = {"format": "skey-backup-v3", "accounts": [{"l": "Test", "u": "u", "p": "p", "s": QA_TOTP}], "fido": None}
        env = encrypt_backup_envelope(sample, "StrongPass!2026")
        assert decrypt_backup_envelope(env, "StrongPass!2026") == sample
        tampered = dict(env)
        raw_ct = bytearray(base64.b64decode(tampered["ct"]))
        raw_ct[0] ^= 0x01
        tampered["ct"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        try:
            decrypt_backup_envelope(tampered, "StrongPass!2026")
            res.fail(".skeybak decrypt accepted tampered ciphertext")
        except Exception:
            res.ok(".skeybak v3 PBKDF2-SHA256 (600k) + AES-256-GCM round-trip & tamper reject OK")
    except ImportError:
        res.skip(".skeybak selftest (install: pip install cryptography)")

    return res.summary(fail_on_skip=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="SKey Pro v3.0 diagnostic & QA script")
    parser.add_argument("--full", action="store_true", help="Run write QA tests (requires --pin)")
    parser.add_argument("--pin", type=str, default=None, help="4-char device PIN (1/2/3/A/B/C) for --full")
    parser.add_argument("--interactive", action="store_true", help="Run interactive tests requiring physical K3 press (e.g. exportable FIDO backup)")
    parser.add_argument("--selftest", action="store_true", help="Run offline self-test (no hardware needed)")
    parser.add_argument("--vid", type=lambda s: int(s, 16), default=None, help="Optional USB VID hex override")
    parser.add_argument("--pid", type=lambda s: int(s, 16), default=None, help="Optional USB PID hex override")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    res = Results()
    print("=== SKey Pro v3.0 Diagnostic (" + ("FULL QA" if args.full else "READ-ONLY") + ") ===")
    dev, vendor_info = check_usb_descriptors(res, args.vid, args.pid)
    check_fido_hid(res)
    check_webusb(res, dev, vendor_info, args.full, args.pin, args.interactive)
    return res.summary()


if __name__ == "__main__":
    raise SystemExit(main())
