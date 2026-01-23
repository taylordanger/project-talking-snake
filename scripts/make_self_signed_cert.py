"""Generate a self-signed TLS certificate and private key for local testing.

Usage:
  python3 scripts/make_self_signed_cert.py --host 127.0.0.1 --out certs

Writes `certs/host.crt` and `certs/host.key` by default.
Requires `cryptography` package (already in requirements).
"""
from __future__ import annotations

import argparse
import os
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def make_self_signed(host: str, out_dir: str, valid_days: int = 365):
    os.makedirs(out_dir, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, host),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(minutes=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=valid_days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host), x509.IPAddress(x509.ipaddress.IPv4Address(host))]) if host.replace('.', '').isdigit() else x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_path = os.path.join(out_dir, f"{host}.crt")
    key_path = os.path.join(out_dir, f"{host}.key")
    with open(cert_path, "wb") as f:
        f.write(cert_pem)
    with open(key_path, "wb") as f:
        f.write(key_pem)

    return cert_path, key_path


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1", help="Host / CN for the cert")
    p.add_argument("--out", default="certs", help="Output directory")
    p.add_argument("--days", default=365, type=int, help="Validity days")
    args = p.parse_args()

    cert, key = make_self_signed(args.host, args.out, args.days)
    print(f"Wrote cert: {cert}\nWrote key: {key}")


if __name__ == "__main__":
    main()
