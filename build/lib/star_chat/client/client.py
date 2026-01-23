import asyncio
import json
import base64
import hashlib
import os
from typing import Optional, TYPE_CHECKING

import srp
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from ..secret import Secret

# Try to import rich for nice UI; provide lightweight fallbacks so the
# editor/type-checker won't show unresolved-import squiggles when the
# environment isn't configured. At runtime the real package will be
# used if available.
if TYPE_CHECKING:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

srp.rfc5054_enable()

Banner = """
[bold cyan]  ███████ ████████ ████████ ████████      ██████   ██    ██  ████████  ████████ [/] 
[bold cyan]  ███      ████   ██    ██   ██   ██    ██        ██    ██  ██    ██     ████   [/]
[bold cyan]  ██████   ████   ██    ██ ████████     ██        ████████  ██    ██     ████   [/]
[bold cyan]  ██████   ████   ████████ ██    ███    ██        ██    ██  ████████     ████   [/]
[bold cyan]     ████  ████   ████████ ██     ██    ██        ██    ██  ████████     ████   [/]
[bold cyan]  ███████   ████   ██    ██ ██     ██     ██████   ██    ██  ██    ██   ████    [/]
[dim]-----------------------------------------------------------------------------------[/dim]
[bold yellow]Welcome to Star Chat! v1.0[/bold yellow]    [
[bold magenta]A secure and encrypted chat application.[/bold magenta]
[bold red] ♥[/] [bold yellow]by theCatwoman[/bold yellow]
"""

class Client:
    def __init__(
      self, server: str, port: int, username: str, password: Optional[str] = None, secure_node: bool = False       
    ):
        self.server = server
        self.port = port
        self.username = username
        self._password_secret = Secret((password or "").encode())
        self.user_id: Optional[str] = None
        self.fernet: Optional[Fernet] = None
        self.room_fernet: Optional[Fernet] = None
        self.room_aead: Optional[ChaCha20Poly1305] = None
        self.secure_node = secure_node
        self.send_seq: int = 0 
          #Disable markup to prevent injection
        self.console = Console(markup=False)
        self.messages_panel = Panel.fit("", title="Messages", border_style="blue")
        self.input_panel = Panel.fit("", title="Input", border_style="green")
        self.messages: list[dict] = []
        self.users: list[dict] = []
        self.connected = False
        self.running = False

        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

    def success(self, message: str) -> None:
        self.console.print(f"[bold green][SUCCESS]{message}[/bold green]")

    def error(self, message: str) -> None:
        self.console.print(f"[bold red][ERROR]{message}[/bold red]")
    
    def info(self, message: str) -> None:
        self.console.print(f"[bold cyan][INFO]{message}[/bold cyan]")

    async def send_json(self, data: dict) -> None:
        line = json.dumps(data) + "\n"
        assert self.writer is not None
        self.writer.write(line.encode())
        await self.writer.drain()

    async def recv_json(self) -> dict:
        assert self.reader is not None
        line = await self.reader.readline()
        if not line:
            raise ConnectionError("Connection closed")
        return json.loads(line.decode())
    


    async def srp_authenticate(self) -> None:
        self.info("Starting SRP authentication --handshake-- ...")
        
        usr = srp.User(b"chat", self._password_secret.as_bytes(), hash_alg=srp.SHA256)
        _, A = usr.start_authentication()

        # Use canonical SRP command names: srp_init / srp_verify
        await self.send_json(
            {
                "cmd": "srp_init",
                "username": self.username,
                "A": base64.b64encode(A).decode(),
            }
        )

        init_resp = await self.recv_json()
        if "error" in init_resp:
            raise ValueError(f"uh ohhhh SRP authentication failed: {init_resp['error']}")
        
        self.user_id = init_resp["user_id"]
        B = base64.b64decode(init_resp["B"])
        salt = base64.b64decode(init_resp["salt"])
        vault_salt = base64.b64decode(init_resp["vault_salt"])

        # derive canonical room_key via HKDF(password, vault_salt)
        hkdf_room = HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_salt, info=b"star-chat-room")
        self.room_key = hkdf_room.derive(self._password_secret.as_memoryview())

        if self.secure_node:
            # using memory hard KDF to resist offline password guessing attacks
            vault_key = hashlib.scrypt(
                self._password_secret.as_bytes(),
                salt=vault_salt,
                n=2**15,
                r=8,
                p=1,
                dklen=32,
            )
        #AEAD for ecryption
            self.vault_aead = ChaCha20Poly1305(vault_key)
        else:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=vault_salt,
                info=b"star-chat-vault-key",
            )
            vault_key = hkdf.derive(self._password_secret.as_memoryview())
            self.fernet = Fernet(base64.urlsafe_b64encode(vault_key))
        M = usr.process_challenge(salt, B)
        if M is None:
            raise ValueError("SRP challenge processing failed")
        
        await self.send_json(
            {
                "cmd": "srp_verify",
                "user_id": self.user_id,
                "M": base64.b64encode(M).decode(),
            }
        )

        verify_resp = await self.recv_json()
        if "error" in verify_resp:
            raise ValueError(verify_resp["error"])

        H_AMK = base64.b64decode(verify_resp["H_AMK"])
        usr.verify_session(H_AMK)

        if not usr.authenticated():
            raise ValueError("SRP authentication failed: session not authenticated")

        # At this point both sides proved SRP knowledge. Clients derive the
        # symmetric keys locally from the shared room_key. Wipe password bytes
        # from the client object after deriving persistent secrets.
        if self.secure_node:
            # AEAD mode: room_key used as master secret; per-message keys are
            # derived from room_key + sender id when sending messages.
            pass
        else:
            # Fernet mode: use first 32 bytes of room_key
            self.fernet = Fernet(base64.urlsafe_b64encode(self.room_key[:32]))
        # wipe password bytes now that keys are derived
        try:
            self._password_secret.clear()
        except Exception:
            pass
        self.success("SRP authentication successful")

    def decrypt_message(self, msg:dict, seq: Optional[int] = None, sender_id: Optional[str] = None, nonce_b64: Optional[str] = None) -> dict:
        #less secure decryption using Fernet
        if not self.secure_node:
            if "text" in msg and msg["text"]:
                try:
                    assert self.fernet is not None
                    decrypted = self.fernet.decrypt(msg["text"].encode()).decode()
                    msg["text"] = decrypted
                except Exception:
                    msg["text"] = "[decryption failure -- vault wiped]"
            return msg

        #more secure decrption using AEAD + simple chaining per sender

        if "text" in msg and msg["text"] and isinstance(seq, int) and sender_id and nonce_b64:
            try:
                nonce = base64.b64decode(nonce_b64)
                #derive per sender chain see deterministic nonce generation in server.py
                hkdf = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=self.room_key,
                    info=b"star-chat-message-key" + sender_id.encode(),
                )
                # ChaCha20Poly1305 doesn't expose _key, use a derived key instead
                chain_key = hkdf.derive(self.room_key)
                #advance chain 'seq' steps
                for _ in range(seq):
                    hkdf_step = HKDF(
                        algorithm=hashes.SHA256(),
                        length=32,
                        salt=None,
                        info=b"star-next",
                    )
                    chain_key = hkdf_step.derive(chain_key)
                hkdf_msg = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=None,
                    info=b"msg",
                )
                mk = hkdf_msg.derive(chain_key)
                aead = ChaCha20Poly1305(mk)
                decrypted = aead.decrypt(nonce, base64.b64decode(msg["text"]), None).decode()
                msg["text"] = decrypted
            except Exception:
                msg["text"] = "[decryption failure -- vault wiped]"
        return msg
    
    def render_message(self) -> None:
        self.console.clear()
        #okay fine only allow markup so you can see the cool banner
        self.console.print(Banner, markup=True)
        self.console.print()

        online_users = ", ".join(u.get("username", "?") for u in self.users) or "none"
        self.console.print(f"[dim]Online users: {online_users}[/dim]")
        self.console.print("-" * 60)
        
        display_messages = (
            self.messages[-15:] if len(self.messages) > 15 else self.messages
        )
        
        for msg in display_messages:
            username = msg.get("username", "unknown")
            text = msg.get("text", "")
            timestamp = str(msg.get)[:19].replace("T", " ")
            style = "green" if username == self.username else "cyan"
            self.console.print(Text(f"{timestamp} {username}: {text}", style=style))
        if not display_messages:
            self.console.print("[dim]uhhhhhhhh...weird...No messages yet...[/dim]")

        self.console.print("-" * 60)
        self.console.print("[dim]Type your message and press Enter to send. press 'q' to quit and format.[/dim]")
            
    async def run(self) -> None:
        try:
            while self.running:
                assert self.reader is not None
                line = await self.reader.readline()
                if not line:
                    break
                    
                data = json.loads(line.decode())
                msg_type = data.get("type", "")

                if msg_type == "init":
                    self.messages = [
                        self.decrypt_message(m) for m in data.get("messages", [])
                    ]
                    self.users = data.get("users", [])
                    self.connected = True
                    self.render_message()
                elif msg_type == "message":
                    msg_data = self.decrypt_message(data.get("data", {}))
                    self.messages.append(msg_data)
                    self.render_message()
                elif msg_type == "user_has_joined":
                    self.users.append(
                        {
                            "user_id": data.get("user_id"),
                            "username": data.get("username"),
                        }
                    )
                    self.render_message()
                elif msg_type == "user_has_left":
                    left_id = data.get("user_id")
                    self.users = [u for u in self.users if u.get("user_id") != left_id]
                    self.render_message()
                
                elif msg_type == "cleared":
                    self.messages = []
                    self.render_message()

                elif msg_type == "wiped":
                    self.messages = []
                    self.info("Vault has been wiped. All messages cleared.")
                    self.render_message()
               
        except asyncio.CancelledError:
            pass
        except Exception:
            self.error("Vault has been wiped remotely. Disconnecting...")
            self.connected = False
        
    async def input_loop(self) -> None:
        loop = asyncio.get_event_loop()
        while self.running:
            try:
                message = await loop.run_in_executor(None, self.console.input, "> ")
                message = message.strip()
                if message.lower() in ("q", "quit", "exit"):
                    self.running = False
                    break
                if message.strip():
                    # increment sequence and derive per-message nonce and key
                    self.send_seq += 1
                    seq = self.send_seq
                    if self.secure_node:
                        # derive per-message nonce (12 bytes) and mk from room_key
                        seq_bytes = seq.to_bytes(8, "big")
                        hkdf_nonce = HKDF(algorithm=hashes.SHA256(), length=12, salt=None, info=b"nonce" + seq_bytes)
                        nonce = hkdf_nonce.derive(self.room_key)
                        hkdf_msg = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"msg" + self.username.encode())
                        mk = hkdf_msg.derive(self.room_key)
                        aead = ChaCha20Poly1305(mk)
                        ct = aead.encrypt(nonce, message.encode(), None)
                        payload = base64.b64encode(ct).decode()
                        nonce_b64 = base64.b64encode(nonce).decode()
                        await self.send_json({"type": "message", "text": payload, "seq": seq, "nonce": nonce_b64})
                    else:
                        assert self.fernet is not None
                        encrypted = self.fernet.encrypt(message.encode()).decode()
                        await self.send_json({"type": "message", "text": encrypted, "seq": seq})
            except (EOFError, KeyboardInterrupt):
                self.running = False
                break
            except asyncio.CancelledError:
                break
    
    async def run_async(self) -> None:
        self.console.clear()
        self.console.print(Banner)
        self.console.print()

        try:
            self.info(f"Connecting to server {self.server}:{self.port}...")
            self.reader, self.writer = await asyncio.wait_for(
                asyncio.open_connection(self.server, self.port), timeout=10
            )
            self.success("Connected to server.")
            await self.srp_authenticate()
            self.running = True

            recieve_task = asyncio.create_task(self.run())
            input_task = asyncio.create_task(self.input_loop())

            done, pending = await asyncio.wait(
                [recieve_task, input_task], return_when=asyncio.FIRST_COMPLETED
            )

            for task in pending:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            self.console.print(f"\n[bold yellow]Disconnected from server. Goodbye![/bold yellow]")

        except asyncio.TimeoutError:
            self.error(f"ConnectionAbortedError: Connection to {self.server}:{self.port} timed out.")
        except ConnectionRefusedError:
            self.error(f"ConnectionRefusedError: Unable to connect to {self.server}:{self.port}.")
        except ConnectionError as e:
            self.error(f"ConnectionError: {e}")
        except ValueError as e:
            self.error(f"AuthFailed:  {e}")
        except Exception:
            import traceback

            self.error("Error Occured")
            traceback.print_exc()
        finally:
            if self.writer:
                self.writer.close()
                try:
                    await self.writer.wait_closed()
                except Exception:
                    pass
    def start_client(self) -> None:
        asyncio.run(self.run_async())

            


 

            

                