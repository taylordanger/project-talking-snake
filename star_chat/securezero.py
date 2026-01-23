"""Python wrapper for optional C-backed secure zeroization.

This module attempts to import the `securezero` extension and exposes
`zeroize(bytearray)` which will call the fast C-backed zeroizer when
available, otherwise falls back to a Python loop.
"""
from __future__ import annotations

try:
    import securezero  # type: ignore
except Exception:
    securezero = None


def zeroize(buf: bytearray) -> None:
    if securezero is not None:
        securezero.zeroize(buf)
        return
    # fallback: best-effort volatile write in Python
    for i in range(len(buf)):
        buf[i] = 0
