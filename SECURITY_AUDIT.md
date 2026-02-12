**Security Audit Package — Star Chat**

Purpose
-------
Provide an audit-ready package and guide for an external cryptographic review focused on KDF/HKDF usage, AEAD derivation, and the small C zeroize helper.

Artifacts included
------------------
- `star_chat/crypto.py` — centralized KDF/HKDF and per-message derivation. Key constants: `SCRYPT_N`, `SCRYPT_R`, `SCRYPT_P`, `ROOM_KEY_LEN`.
- `star_chat/secret.py` and `star_chat/securezero.py` + `ext/securezero/securezero.c` — secret container and optional C-backed zeroization.
- `scripts/audit_reproducer.py` — reproducible harness to derive room/vault/message keys from an input password and salt.
- `scripts/ACME_README.md` and `scripts/make_self_signed_cert.py` — TLS helpers (for operational context).

Areas to review
---------------
1. HKDF contexts and `info` strings
   - Confirm `info` values (e.g., `b"star-chat-room"`, `b"star-chat-vault-key"`, `b"star-chat-message-key"`) provide proper domain separation and include explicit protocol/versioning if needed.
2. Scrypt parameters (`SCRYPT_N`, `SCRYPT_R`, `SCRYPT_P`)
   - Evaluate current defaults (module-level constants). Recommend per-hardware guidance and testing instructions to select production values.
3. AEAD derivation
   - Review per-message key/nonce derivation in `derive_message_nonce_and_key()` for uniqueness, non-malleability, and resistance to nonce reuse across senders/seq.
4. SRP integration
   - Validate SRP usage and ensure no secrets are ever sent in clear; confirm correct handling of SRP proofs and session key usage.
5. C zeroize extension
   - Review `ext/securezero/securezero.c` for correct use of `volatile` writes, absence of compiler optimizations that might elide writes, and cross-platform behavior.
6. Side-channel and memory exposure
   - Assess any temporary copies of password material, Python/C extension interactions, and recommendations for using OS-backed secure memory or libsodium.

Suggested auditor tasks
----------------------
- Run the `scripts/audit_reproducer.py` reproducer with sample inputs to verify the derived keys match expected outputs.
- Static review of `star_chat/crypto.py` and `ext/securezero/securezero.c`.
- Dynamic tests: fuzz message parsing, test nonce reuse scenarios, and attempt to decrypt messages with altered HKDF contexts.
- Provide recommended SCRYPT parameters and a migration plan for existing deployments.

Deliverables requested from auditor
---------------------------------
- A prioritized list of code changes to address security issues (if any).
- Recommended KDF parameters with justification and tests.
- Review notes on the C extension and suggested replacement (e.g., use libsodium) if needed.

How to run reproducer
---------------------
```bash
# from repo root
PYTHONPATH=. python3 scripts/audit_reproducer.py --password testpass --vault-salt $(python3 -c "import os,base64;print(base64.b64encode(os.urandom(16)).decode())")
```

Contact and coordination
------------------------
Attach the auditor's report as PR comments or a repository artifact and open issues for any remediation work.
