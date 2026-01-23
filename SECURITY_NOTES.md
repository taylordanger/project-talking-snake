Security notes and next steps
=============================

Summary of quick hardening steps applied:

- Server and client now wipe in-memory password references (`self._password` / `self.password`) after deriving `room_key` and vault keys where possible.
- Added integration test that performs SRP handshake and a single encrypted message exchange.
- Added CI workflow to run tests on push/pull_request.
- Added minimal `pyproject.toml` and top-level `requirements.txt` for easier environment setup.

Remaining recommended work (manual audit required):

- SRP parameter review: validate group/prime sizes and SRP verifier storage choices against current best practice.
- KDF hardening: review scrypt parameters (N, r, p) and HKDF usage (salt/infos) for desired threat model.
- AEAD key derivation: ensure per-message nonces and derived keys follow AEAD recommendations; consider explicit HKDF expand steps with labelled context.
- Memory wiping: Python cannot guarantee zeroing of immutable byte strings; consider using a dedicated secret storage C-extension or OS-level secret handling for high-security use.
- Remove local editor shims for `srp`/`rich` once the environment is pinned to avoid accidental shipping of stub implementations.
- Add TLS cert management guidance and automated checks for real deployments.

If you want, I can open PR-ready patches for any of the remaining items (e.g., scrypt parameter update, AEAD derivation refactor, removal of shims).