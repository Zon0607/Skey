# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Zon0607

Import("env")


def _flatten_flags(items):
    out = []
    for item in items:
        if isinstance(item, (list, tuple)):
            out.extend(_flatten_flags(item))
        else:
            out.append(item)
    return out


def patch_qrcode_c_std(build_env, node):
    cflags = _flatten_flags(build_env.get("CFLAGS", []))
    if "-std=gnu23" not in cflags:
        return node
    patched = [f for f in cflags if f != "-std=gnu23"] + ["-std=gnu17"]
    return build_env.Object(node, CFLAGS=patched)


env.AddBuildMiddleware(patch_qrcode_c_std, "*QRCode*qrcode.c")
