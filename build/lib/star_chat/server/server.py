import asyncio
import json
import base64
import os
import re
from collections import deque
import readline
from time import monotonic
from typing import Optional
import ssl
from dataclasses import asdict
from contextlib import suppress
from typing import Optional
from asyncio import StreamReader, StreamWriter
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from .models import Message, UserSession
from .stores import MessageStore, UserSessionStore
from .managers import ConnectionManager
from .srp_auth import SRPAuthManager
from ..secret import Secret

b64e = lambda x: base64.b64encode(x).decode()
b64d = base64.b64decode
b64u = base64.urlsafe_b64encode

class ChatServer:
    __slots__ = (
        "message_store",
        "session_store",
        "connection_manager",
        "srp_manager",
        "vault_salt",
        "_password_secret",
        "room_key",
        "_cleanup_task",
        "secure_node",
        "no_history",
        "_srp_attempts",
        "_msg_attempts",
    )

    def __init__(self, password: str, secure_node: bool = False, no_history: bool = False):
        # store password bytes temporarily to derive room key; keep in mutable buffer
        self._password_secret = Secret((password or "").encode())
        self.message_store = MessageStore(maxlen=500 if (secure_node and not no_history) else None)
        self.session_store = UserSessionStore()
        self.connection_manager = ConnectionManager(self.session_store)
        self.srp_manager = SRPAuthManager(password)
        self.vault_salt = os.urandom(0x10)
        # derive canonical room_key from password + vault_salt via HKDF
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=self.vault_salt, info=b"star-chat-room")
        # derive using a memoryview of the mutable secret buffer
        self.room_key = hkdf.derive(self._password_secret.as_memoryview())
        # wipe secret buffer as early as possible
        try:
            self._password_secret.clear()
        except Exception:
            pass
        self.secure_node = secure_node
        self.no_history = no_history
        self._srp_attempts: dict[str,deque[float]] = {}
        self._msg_attempts: dict[str,deque[float]] = {}
        self._cleanup_task: Optional[asyncio.Task] = None

    async def start(self, host: str, port: int, ssl_ctx: Optional[ssl.SSLContext] = None):
        server = await asyncio.start_server(self._handle_client, host, port, ssl=ssl_ctx)
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())
        addr = server.sockets[0].getsockname()
        print(f"[*] Serving on {addr[0]}:{addr[1]}")
        async with server:
            await server.serve_forever()
    
    async def stop(self):
        if self._cleanup_task:
            self._cleanup_task.cancel()
            await asyncio.gather(self._cleanup_task, return_exceptions=True)
    
    async def _cleanup_loop(self):
        while 1:
            await asyncio.sleep(0x12C)
            self.session_store.cleanup_stale()

    async def _handle_client(self, reader:StreamReader, writer: StreamWriter):
        addr = writer.get_extra_info("peername")
        client_ip = addr[0] if addr else "unknown"
        user_id = None
        print(f"[+] Connection from {addr[0]}:{addr[1]}")

        try:
            session = await self._handle_auth(reader, writer, client_ip)
            if not session:
                print(f"[-] Authentication failed for {addr[0]}:{addr[1]}")
                return
            user_id = session.user_id
            print(f"[+] Authenticated user {user_id} from {addr[0]}:{addr[1]}")
            await self._handle_chat(reader, writer, session)
        except (asyncio.IncompleteReadError, ConnectionResetError, OSError):
            pass
        except Exception as e:
            print(f"[!] Error with client {addr[0]}:{addr[1]}: {e}")
        finally:
            if user_id:
                await self.connection_manager.disconnect(user_id)
                self.session_store.remove(user_id)
                await self.connection_manager.broadcast(
                    json.dumps({"type": "user_left", "user_id": user_id})
                )
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()
            print(f"[-] Disconnected {addr[0]}:{addr[1]}")
        
    async def _handle_auth(self, reader:StreamReader, writer: StreamWriter, client_ip:str) -> Optional[UserSession]:
        # SRP authentication logic here
        readline = lambda: asyncio.wait_for(reader.readline(), timeout=0x1E)

        if self.secure_node and not self._srp_allowed(client_ip):
            return await self._send_error(writer, "Rate limit exceeded for authentication attempts.")
        
        line = await readline()
        if not line:
            return None
        
        try:
            data = json.loads(line.decode())
        except json.JSONDecodeError:
            return await self._send_error(writer, "Invalid JSON format.")
        
        if data.get("cmd") != "srp_init":
            return await self._send_error(writer, "Expected srp_init command.")
        
        username = data.get("username", "unknown")
        client_public_b64 = data.get("A")

        if self.secure_node:
            #Restrict usernames to alphanumeric and underscores only
            if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_\-]{1,32}", username):
                return await self._send_error(writer, "Invalid username")
            
        if not client_public_b64:
            return await self._send_error(writer, "Missing A")
        
        if self.session_store.username_exists(username):
            return await self._send_error(writer, "Username already exists.")
        
        try:
            client_public = b64d(client_public_b64)
            user_id, B, salt = self.srp_manager.init_auth(username, client_public)
        except Exception:
            return await self._send_error(writer, "SRP init failed")

        # Return SRP challenge and the room vault salt (clients derive room key locally)
        await self._send_json(
            writer,
            {
                "user_id": user_id,
                "B": b64e(B),
                "salt": b64e(salt),
                "vault_salt": b64e(self.vault_salt),
            },
        )

        line = await readline()
        if not line:
            return None

        try:
            data = json.loads(line.decode())
        except json.JSONDecodeError:
            return await self._send_error(writer, "Invalid JSON")

        if data.get("cmd") != "srp_verify":
            return await self._send_error(writer, "Expected srp_verify")

        recv_user_id = data.get("user_id")
        client_proof_b64 = data.get("M")

        if recv_user_id != user_id or not client_proof_b64:
            return await self._send_error(writer, "Invalid verify request")

        try:
            client_proof = b64d(client_proof_b64)
            H_AMK, session_key = self.srp_manager.verify_auth(user_id, client_proof)
        except ValueError as e:
            return await self._send_error(writer, str(e))

        # Do not send symmetric keys over the wire. Clients will derive the
        # shared room key from the password + vault_salt using HKDF.
        session = UserSession(
            user_id=user_id,
            ip=client_ip,
            username=username,
            fernet_key=None,
        )
        self.session_store.add(session)

        # Always return only the server proof (H_AMK). Clients derive keys locally.
        await self._send_json(writer, {"H_AMK": b64e(H_AMK)})

        return session
    
    async def _handle_chat(
        self, reader: StreamReader, writer: StreamWriter, session: UserSession
    ):
        user_id = session.user_id

        await self.connection_manager.connect(user_id, writer)

        messages = [] if self.no_history else self.message_store.get_all()
        users = self.session_store.get_all()

        await self._send_json(
            writer,
            {
                "type": "init",
                "messages": [asdict(m) for m in messages],
                "users": [
                    {"user_id": u.user_id, "username": u.username} for u in users
                ],
            },
        )

        await self.connection_manager.broadcast(
            json.dumps(
                {
                    "type": "user_joined",
                    "user_id": user_id,
                    "username": session.username,
                }
            ),
            exclude_user=user_id,
        )

        while 1:
            line = await reader.readline()
            if not line:
                break

            self.session_store.update_activity(user_id)

            try:
                data = json.loads(line.decode())
            except json.JSONDecodeError:
                continue

            msg_type = data.get("type")

            match msg_type:
                case "message":
                    # Message rate limiting per user in secure mode
                    if self.secure_node and not self._msg_allowed(user_id):
                        continue
                    text = data.get("text", "")
                    if self.secure_node and len(text) > 8192:
                        # Drop overly large messages in secure mode
                        continue
                    # Forward AEAD headers when present
                    seq = data.get("seq") if isinstance(data.get("seq"), int) else None
                    nonce = data.get("nonce") if isinstance(data.get("nonce"), str) else None
                    # Simple replay protection: require seq to be increasing per-session when provided
                    if isinstance(seq, int):
                        if seq <= (session.last_seq or -1):
                            # replay or out-of-order - drop
                            continue
                        session.last_seq = seq
                    message = Message(
                        text=text,
                        user_ip=session.ip,
                        username=session.username,
                    )
                    if not self.no_history:
                        self.message_store.add(message)
                    await self.connection_manager.broadcast(
                        json.dumps({
                            "type": "message",
                            "data": asdict(message),
                            "sender_id": user_id,
                            "seq": seq,
                            "nonce": nonce,
                        })
                    )

                case "clear":
                    if not self.no_history:
                        self.message_store.clear()
                    await self.connection_manager.broadcast(
                        json.dumps({"type": "cleared"})
                    )

    def _srp_allowed(self, ip: str) -> bool:
        # Allow up to 20 SRP inits per 60s per IP
        window = 60.0
        limit = 20
        now = monotonic()
        dq = self._srp_attempts.setdefault(ip, deque())
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    def _msg_allowed(self, user_id: str) -> bool:
        # Allow up to 20 messages per 10s per user
        window = 10.0
        limit = 20
        now = monotonic()
        dq = self._msg_attempts.setdefault(user_id, deque())
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    async def _send_json(self, writer: StreamWriter, data: dict):
        writer.write((json.dumps(data) + "\n").encode())
        await writer.drain()

    async def _send_error(self, writer: StreamWriter, error: str) -> None:
        await self._send_json(writer, {"error": error})
        return None


def run_server(
    host: str = "0.0.0.0",
    port: int = 0x1F40,
    password: Optional[str] = None,
    secure_node: bool = False,
    no_history: bool = False,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
):
    server = ChatServer(password or "", secure_node=secure_node, no_history=no_history)
    ssl_ctx: Optional[ssl.SSLContext] = None
    # Require TLS for non-localhost deployments by default
    if not tls_cert or not tls_key:
        if host not in ("127.0.0.1", "localhost", "::1"):
            print("[!] TLS certificate and key not provided. Refusing to start server in insecure mode for non-localhost host.")
            print("    To allow plaintext for testing set CMD_CHAT_ALLOW_PLAINTEXT=1")
            if os.getenv("CMD_CHAT_ALLOW_PLAINTEXT") != "1":
                return
    if tls_cert and tls_key:
        try:
            ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ssl_ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
        except Exception as e:
            print(f"[!] TLS setup failed: {e}")
            ssl_ctx = None
    try:
        asyncio.run(server.start(host, port, ssl_ctx))
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
