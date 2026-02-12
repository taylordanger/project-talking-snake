"""Audit reproducer: derive room/vault/message keys for a given password and vault_salt.

This script prints base64-encoded room_key and vault_key and a sample message key/nonce.
"""
import argparse
import base64
import os

from star_chat.secret import Secret
from star_chat.crypto import derive_room_key, derive_vault_key_from_room_key, derive_message_nonce_and_key


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--password", required=True)
    p.add_argument("--vault-salt", required=False)
    p.add_argument("--sender", default="alice")
    p.add_argument("--seq", type=int, default=1)
    p.add_argument("--secure-node", action="store_true")
    args = p.parse_args()

    pwd = args.password.encode()
    if args.vault_salt:
        vault_salt = base64.b64decode(args.vault_salt)
    else:
        vault_salt = os.urandom(16)

    secret = Secret(pwd)
    room_key = derive_room_key(secret.as_memoryview(), vault_salt)
    vault_key = derive_vault_key_from_room_key(room_key, vault_salt, args.secure_node, password_bytes=secret.as_bytes()) if args.secure_node else derive_vault_key_from_room_key(room_key, vault_salt, False)

    nonce, mk = derive_message_nonce_and_key(room_key, args.sender, args.seq)

    print("vault_salt_b64:", base64.b64encode(vault_salt).decode())
    print("room_key_b64:", base64.b64encode(room_key).decode())
    print("vault_key_b64:", base64.b64encode(vault_key).decode())
    print("message_nonce_b64:", base64.b64encode(nonce).decode())
    print("message_key_b64:", base64.b64encode(mk).decode())


if __name__ == "__main__":
    main()
