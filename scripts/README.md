Exchange test
-------------

This script runs a short in-process server + two headless clients to verify SRP authentication and a single encrypted message exchange.

Quick run (from project root):

```bash
PYTHONPATH=. python3 scripts/exchange_test.py
```

TLS helper
----------

Generate a self-signed certificate for local TLS testing:

```bash
python3 scripts/make_self_signed_cert.py --host 127.0.0.1 --out certs
# creates certs/127.0.0.1.crt and certs/127.0.0.1.key
```

Run the server with TLS (example):

```bash
# from project root (server module exposes run_server() — use entrypoint or run via python)
PYTHONPATH=. python3 -c "from star_chat.server.server import run_server; run_server(host='127.0.0.1', port=5003, password='testpass', tls_cert='certs/127.0.0.1.crt', tls_key='certs/127.0.0.1.key')"
```

Notes:
- The script uses a test password (`testpass`) and starts the server on `127.0.0.1:5003`.
- It prints the decrypted message received by the second client and exits.
- Ensure project dependencies from `requirements.txt` are installed in your Python environment.
