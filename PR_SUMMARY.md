Security hardening: crypto centralization, KDF tuning, TLS & zeroization

This PR centralizes cryptographic derivation into `star_chat/crypto.py`, tunes KDF/scrypt parameters for stronger defaults, adds an optional OS keyring secret loader, provides a helper to generate self-signed TLS certs (`scripts/make_self_signed_cert.py`), scaffolds a minimal C extension for secure zeroization (`ext/securezero` + `star_chat/securezero.py`) and updates CI to build the extension and cache wheels/dist. Tests pass locally.

Notes for reviewers:
- See `star_chat/crypto.py` for KDF choices and `SCRYPT_N` which should be reviewed for your production hardware.
- The C extension is minimal and optional; the Python fallback remains available.
- CI workflow `.github/workflows/package-and-test.yml` now builds wheels on Linux/macOS and caches pip/dist.

Please review cryptographic parameters and the zeroization approach before merging; recommend an external crypto audit for production use.
