import asyncio
import base64
import json
from contextlib import suppress
from star_chat.server.server import ChatServer
from star_chat.client.client import Client

async def run_exchange():
    srv = ChatServer('testpass', secure_node=False, no_history=True)
    server_task = asyncio.create_task(srv.start('127.0.0.1', 5003, ssl_ctx=None))
    await asyncio.sleep(0.25)
    try:
        # Client A (alice)
        a = Client('127.0.0.1', 5003, 'alice', 'testpass', secure_node=False)
        ar, aw = await asyncio.open_connection('127.0.0.1', 5003)
        a.reader, a.writer = ar, aw
        await a.srp_authenticate()
        # discard alice's init
        await a.reader.readline()

        # Client B (bob)
        b = Client('127.0.0.1', 5003, 'bob', 'testpass', secure_node=False)
        br, bw = await asyncio.open_connection('127.0.0.1', 5003)
        b.reader, b.writer = br, bw
        await b.srp_authenticate()
        # discard bob's init
        await b.reader.readline()

        # Client A sends encrypted message
        msg_text = 'hello from alice'
        assert a.fernet is not None
        encrypted = a.fernet.encrypt(msg_text.encode()).decode()
        await a.send_json({'type': 'message', 'text': encrypted, 'seq': 1})

        # Client B reads until it receives a 'message' broadcast
        while True:
            line = await b.reader.readline()
            if not line:
                print('no data received')
                return
            data = json.loads(line.decode())
            if data.get('type') == 'message':
                payload = data.get('data', {})
                decrypted = b.decrypt_message(payload)
                print('DECRYPTED_RECEIVED:', decrypted.get('text'), flush=True)
                break

    finally:
        try:
            aw.close(); await aw.wait_closed()
        except Exception:
            pass
        try:
            bw.close(); await bw.wait_closed()
        except Exception:
            pass
        await srv.stop()
        server_task.cancel()
        with suppress(Exception):
            await server_task

if __name__ == '__main__':
    asyncio.run(run_exchange())
