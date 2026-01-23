from typing import Optional


class Secret:
    """A small secrets container using a mutable bytearray so we can
    attempt to overwrite secret material when no longer needed.

    Note: Python cannot guarantee zeroing of all copies made by C
    extensions or the interpreter; this is a best-effort helper for
    reducing the lifetime of one in-process copy.
    """

    def __init__(self, data: Optional[bytes] = None):
        self._buf = bytearray(data or b"")

    def set(self, data: bytes) -> None:
        self.clear()
        self._buf.extend(data)

    def as_bytes(self) -> bytes:
        return bytes(self._buf)

    def as_memoryview(self) -> memoryview:
        return memoryview(self._buf)

    def clear(self) -> None:
        try:
            # Prefer C-backed zeroize if available
            from .securezero import zeroize as _zeroize

            _zeroize(self._buf)
        except Exception:
            for i in range(len(self._buf)):
                self._buf[i] = 0
        # keep buffer but make it empty
        try:
            del self._buf[:]
        except Exception:
            pass

    def __len__(self) -> int:
        return len(self._buf)

    @classmethod
    def from_keyring(cls, service: str, username: str) -> "Secret":
        """Load secret from the OS keyring (if available) into a Secret container.

        Requires the `keyring` package to be installed. This is optional and
        falls back to raising ImportError if the environment does not support it.
        """
        try:
            import keyring
        except Exception as e:
            raise ImportError("keyring package is required for from_keyring()") from e

        pw = keyring.get_password(service, username)
        if pw is None:
            raise ValueError("no secret found in keyring for given service/username")
        return cls(pw.encode())
