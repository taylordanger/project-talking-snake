from .server import run_server


import argparse
import os

from star_chat.server import run_server
from star_chat.client import Client

__all__ = ["run_server"]

def main():
    parser = argparse.ArgumentParser(description="Command-line chat application")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve_p = subparsers.add_parser("serve", help="Run server")
    serve_p.add_argument("ip_address")
    serve_p.add_argument("port")
    serve_p.add_argument("--password", "-p", required=True)
    serve_p.add_argument("--secure", action="store_true", help="Enable secure mode")
    serve_p.add_argument("--no-history", action="store_true", help="Disable message history")
    serve_p.add_argument("--tls-cert", help="Path to TLS certificate")
    serve_p.add_argument("--tls-key", help="Path to TLS private key")

    connect_p = subparsers.add_parser("connect", help="Connect to server")
    connect_p.add_argument("ip_address")
    connect_p.add_argument("port")
    connect_p.add_argument("username")
    connect_p.add_argument("password")
    connect_p.add_argument("--secure", action="store_true", help="Enable secure mode")

    args = parser.parse_args()

    if args.command == "serve":
        run_server(
            host=args.ip_address,
            port=int(args.port),
            password=args.password,
            secure_node=bool(args.secure or os.getenv("CMD_CHAT_SECURE") == "1"),
            no_history=bool(args.no_history or os.getenv("CMD_CHAT_NO_HISTORY") == "1"),
            tls_cert=args.tls_cert or os.getenv("CMD_CHAT_TLS_CERT"),
            tls_key=args.tls_key or os.getenv("CMD_CHAT_TLS_KEY"),
        )
    elif args.command == "connect":
        Client(
            server=args.ip_address,
            port=int(args.port),
            username=args.username,
            password=args.password,
            secure_node=bool(args.secure or os.getenv("CMD_CHAT_SECURE") == "1"),
        ).start_client()


if __name__ == "__main__":
    main()
