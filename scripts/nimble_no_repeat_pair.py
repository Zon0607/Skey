# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Zon0607

import re
from pathlib import Path

Import("env")


MARKER = "/* SKEY_PATCHED_NO_REPEAT_PAIRING */"
PATTERN = re.compile(
    r"case\s+BLE_GAP_EVENT_REPEAT_PAIRING\s*:\s*\{.*?\}\s*//\s*BLE_GAP_EVENT_REPEAT_PAIRING",
    re.DOTALL,
)
REPLACEMENT = """case BLE_GAP_EVENT_REPEAT_PAIRING: {
            /* SKEY_PATCHED_NO_REPEAT_PAIRING */
            return BLE_GAP_REPEAT_PAIRING_IGNORE;
        } // BLE_GAP_EVENT_REPEAT_PAIRING"""


def patch_nimble_no_repeat_pairing():
    libdeps_dir = Path(env.subst("$PROJECT_LIBDEPS_DIR"))
    pioenv = env.subst("$PIOENV")
    target = libdeps_dir / pioenv / "NimBLE-Arduino" / "src" / "NimBLEServer.cpp"
    if not target.is_file():
        raise RuntimeError(f"Expected NimBLEServer.cpp not found at: {target}")
    text = target.read_text(encoding="utf-8")
    if MARKER in text:
        return
    if not PATTERN.search(text):
        raise RuntimeError(
            f"Could not find BLE_GAP_EVENT_REPEAT_PAIRING block in {target}"
        )
    patched, count = PATTERN.subn(REPLACEMENT, text, count=1)
    if count != 1 or "ble_store_util_delete_peer" in PATTERN.search(patched).group(0):
        raise RuntimeError(f"Failed to patch BLE_GAP_EVENT_REPEAT_PAIRING in {target}")
    target.write_text(patched, encoding="utf-8")
    print(f"[skey] Patched BLE_GAP_EVENT_REPEAT_PAIRING -> IGNORE in {target}")


patch_nimble_no_repeat_pairing()
