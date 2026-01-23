"""
Lightweight shim to help the editor (Pylance) resolve `import srp` when
an environment mismatch prevents the real package from being discovered.
At runtime this will import and re-export the real `srp` package if
available; otherwise it provides minimal stubs so the code can still be
imported for static analysis.
"""
from typing import Any

try:
    # Prefer the real package if available
    import srp as _real_srp  # type: ignore
except Exception:
    _real_srp = None

if _real_srp is not None:
    # Re-export everything from the real package
    from _real_srp import *  # type: ignore
else:
    # Minimal stubs for static analysis / editing. These are NOT full
    # implementations and should not be relied on at runtime.
    class Verifier:
        def __init__(self, *args: Any, **kwargs: Any) -> None:  # type: ignore
            pass

        def get_challenge(self):
            return b"", b""

        def verify_session(self, proof: bytes) -> bytes | None:  # type: ignore
            return None

        def get_session_key(self) -> bytes | None:  # type: ignore
            return None

    class User:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def start_authentication(self):
            return None, b""

        def process_challenge(self, salt: bytes, B: bytes):
            return b""

        def verify_session(self, H_AMK: bytes) -> None:
            pass

        def authenticated(self) -> bool:
            return False

        def vault_session_key(self) -> bytes:
            return b""  # type: ignore

    def create_salted_verification_key(*args: Any, **kwargs: Any):
        return b"", b""

    def rfc5054_enable() -> None:
        return None

    SHA256 = object()

# End of shim
