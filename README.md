# Star Chat

I built this project to provide a simple encrypted chat server and client that I can run locally and share with others. It uses SRP for authentication and strong symmetric encryption for message privacy so I can experiment with secure messaging without trusting a third party.

## What this does

1. Implements a server component that accepts connections and coordinates users and messages.
2. Implements a client component that authenticates using SRP and derives encryption keys locally.
3. Supports two vault modes. One uses Fernet for convenience. The other uses AEAD with ChaCha20 Poly1305 for per message keys.

## Requirements

This project is written for modern versions of Python. I use a virtual environment when I work on it.

## Install and run

Create a virtual environment and install the requirements

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Start the server

```bash
python -m star_chat.star_chat
```

Run a minimal client from a Python shell or a small script

```python
from star_chat.client.client import Client
c = Client('127.0.0.1', 12345, 'alice', 'password')
c.start_client()
```

Adjust the host and port as needed for your environment.

## Development and tests

Run the test suite with pytest

```bash
pytest
```

Tests and example code live under the `star_chat` and `tests` folders so you can see how the server and client interact.

## Security notes

Authentication is based on SRP. Once the SRP exchange completes the client and the server derive local symmetric keys from the shared secret. Message encryption uses one of two modes depending on configuration. I added a simple vault wipe mechanism the server can trigger which clears stored messages on connected clients.

This repository is for learning and experimentation. If you plan to use this in production you should review the code and threat model carefully and add hardened operational controls.

## Contributing

If you want to contribute, open an issue so we can discuss the change first. I accept pull requests for small focused improvements and tests.

## License

Add a license file to make the terms explicit. I have not included a license by default.
