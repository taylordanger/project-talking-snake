Audit reproducer and notes
==========================

Files included for audit:

- `SECURITY_AUDIT.md` — high-level audit package and checklist.
- `scripts/audit_reproducer.py` — reproducer to derive room/vault/message keys.

Running the reproducer
----------------------

```bash
PYTHONPATH=. python3 scripts/audit_reproducer.py --password testpass
```

For deterministic reproductions, pass a base64 `--vault-salt`:

```bash
PYTHONPATH=. python3 scripts/audit_reproducer.py --password testpass --vault-salt <b64>
```

Deliver these outputs to your auditor along with a pointer to `star_chat/crypto.py` and `ext/securezero/securezero.c`.
