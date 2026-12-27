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
        if env.GetOption("clean") or "compiledb" in COMMAND_LINE_TARGETS:
            return
        raise RuntimeError(f"Expected NimBLEServer.cpp not found at: {target}")
    with target.open("r", encoding="utf-8", newline="") as f:
        text = f.read()
    if MARKER in text:
        existing = PATTERN.search(text)
        if (
            not existing
            or MARKER not in existing.group(0)
            or "BLE_GAP_REPEAT_PAIRING_IGNORE" not in existing.group(0)
            or "BLE_GAP_REPEAT_PAIRING_RETRY" in existing.group(0)
            or "ble_store_util_delete_peer" in existing.group(0)
        ):
            raise RuntimeError(
                f"Corrupt or incomplete BLE_GAP_EVENT_REPEAT_PAIRING patch in {target}"
            )
        return
    if not PATTERN.search(text):
        raise RuntimeError(
            f"Could not find BLE_GAP_EVENT_REPEAT_PAIRING block in {target}"
        )
    eol = "\r\n" if "\r\n" in text else "\n"
    repl = REPLACEMENT.replace("\n", eol)
    patched, count = PATTERN.subn(repl, text, count=1)
    if count != 1 or "ble_store_util_delete_peer" in PATTERN.search(patched).group(0):
        raise RuntimeError(f"Failed to patch BLE_GAP_EVENT_REPEAT_PAIRING in {target}")
    with target.open("w", encoding="utf-8", newline="") as f:
        f.write(patched)
    print(f"[skey] Patched BLE_GAP_EVENT_REPEAT_PAIRING -> IGNORE in {target}")


patch_nimble_no_repeat_pairing()
