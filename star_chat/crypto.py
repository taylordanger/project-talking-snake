from __future__ import annotations

import hashlib
import base64
from typing import Tuple
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# Tunable KDF parameters. These defaults are conservative for local testing
# but should be reviewed and increased for production deployments depending
# on target hardware and threat model.
# - SCRYPT_N: CPU/memory cost parameter (power of two). Higher = slower.
# - SCRYPT_R/P: block size and parallelization.
SCRYPT_N = 2 ** 17  # 131072 - moderate, increases CPU + memory cost
SCRYPT_R = 8
SCRYPT_P = 1

# HKDF output lengths
ROOM_KEY_LEN = 32
VAULT_KEY_LEN = 32
MSG_KEY_LEN = 32
NONCE_LEN = 12


def derive_room_key(password: bytes | memoryview, vault_salt: bytes) -> bytes:
    """Derive a canonical ROOM_KEY_LEN-byte room key from password material and vault salt."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=ROOM_KEY_LEN, salt=vault_salt, info=b"star-chat-room")
    return hkdf.derive(password)


def derive_vault_key_from_room_key(room_key: bytes, vault_salt: bytes, secure_node: bool, password_bytes: bytes | None = None) -> bytes:
    """Derive a 32-byte vault key used for message encryption.

    - In `secure_node` mode we prefer an scrypt-based derivation from the
      original password (requires `password_bytes`).
    - Otherwise derive from the `room_key` via HKDF with `vault_salt`.
    """
    if secure_node:
        if password_bytes is None:
            raise ValueError("password_bytes required for secure_node vault key derivation")
        # Use scrypt with tunable parameters defined above.
        return hashlib.scrypt(password_bytes, salt=vault_salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=VAULT_KEY_LEN)

    hkdf = HKDF(algorithm=hashes.SHA256(), length=VAULT_KEY_LEN, salt=vault_salt, info=b"star-chat-vault-key")
    return hkdf.derive(room_key)


def fernet_key_from_vault_key(vault_key: bytes) -> bytes:
    """Return a base64 urlsafe key suitable for Fernet (derived from vault_key)."""
    return base64.urlsafe_b64encode(vault_key)


def derive_message_nonce_and_key(room_key: bytes, sender_id: str, seq: int) -> Tuple[bytes, bytes]:
        """Derive a deterministic per-sender, per-sequence nonce (NONCE_LEN bytes) and AEAD key (MSG_KEY_LEN bytes).

        Notes:
        - This implements the same deterministic chaining as before but uses module-level constants
            for sizes and parameters to make tuning easier.
        - The iterative HKDF stepping is simple but may be inefficient for very large `seq` values;
            a real ratchet or HMAC-DRBG would be preferable for high-throughput systems.
        """
        seq_bytes = int(seq).to_bytes(8, "big")
        # per-sender chain seed
        hkdf_chain = HKDF(algorithm=hashes.SHA256(), length=MSG_KEY_LEN, salt=room_key, info=b"star-chat-message-key" + sender_id.encode())
        chain_key = hkdf_chain.derive(room_key)

        # Instead of iterating HKDF `seq` times, derive message key and nonce
        # using a single HKDF each that includes the sequence counter in the
        # `info` field. This is deterministic, constant-time in seq, and
        # avoids expensive iterative derivations for high seq values.
        info_msg = b"star-chat-message-key" + sender_id.encode() + seq_bytes
        mk = HKDF(algorithm=hashes.SHA256(), length=MSG_KEY_LEN, salt=room_key, info=info_msg).derive(room_key)

        info_nonce = b"star-chat-message-nonce" + sender_id.encode() + seq_bytes
        nonce = HKDF(algorithm=hashes.SHA256(), length=NONCE_LEN, salt=room_key, info=info_nonce).derive(room_key)

        return nonce, mk
