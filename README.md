# Encrypted Chat App

A command-line chat application with **true end-to-end encryption** over a
central relay server. Messages are encrypted and signed on the sender's machine
and only decrypted on the recipient's machine — **the server never sees
plaintext and never holds any private key.**

Built with Python's standard library for networking and the
[`cryptography`](https://cryptography.io) library for the cryptographic
primitives.

---

## What "end-to-end" means here

A lot of "encrypted chat" projects only encrypt the connection between the
client and the server (transport encryption). The server can still read every
message. This project is different: the server is a **dumb relay**. It routes
opaque ciphertext blobs between users and serves as a public-key directory —
but it cannot read a single message, even if it is fully compromised.

```
  Alice                         Relay Server                        Bob
  -----                         ------------                        ---
  plaintext                                                     plaintext
     |  encrypt + sign                                    verify + decrypt  ^
     v                                                                      |
  ciphertext  ───────────────▶  relays blob  ───────────────▶  ciphertext ─┘
                                (cannot read)
```

## Cryptographic design

| Purpose | Primitive | Why |
|---|---|---|
| Key agreement | **X25519** (ECDH) | Two users derive a shared secret without ever transmitting it |
| Key derivation | **HKDF-SHA256** | Turns the raw ECDH secret into a clean 32-byte key |
| Message encryption | **ChaCha20-Poly1305** (AEAD) | Fast authenticated encryption — confidentiality *and* integrity |
| Authentication | **Ed25519** signatures | Proves who really sent a message and that it wasn't altered |

**Sending a message (Alice → Bob):**

1. Alice fetches Bob's public keys from the relay.
2. `X25519 ECDH(alice_private, bob_public)` → raw shared secret.
3. `HKDF-SHA256(secret)` → 32-byte symmetric key.
4. Encrypt the message with ChaCha20-Poly1305 under a fresh 96-bit nonce.
   The sender and recipient names are bound in as *associated data*, so a
   message can't be silently redirected to someone else.
5. Sign the ciphertext with Alice's Ed25519 key.
6. Pack `signature || nonce || ciphertext+tag`, base64-encode, and relay it.

Bob reverses the process: verify Alice's signature, run ECDH to derive the same
key, and decrypt. Because ECDH is symmetric, both sides compute the identical
key without it ever crossing the network.

## Project layout

```
crypto_utils.py    All cryptography: key gen, ECDH+HKDF, AEAD, signatures, envelope
relay_server.py    Central relay + public-key directory (sees only ciphertext)
client.py          CLI client: generates keys, encrypts/decrypts locally
test_e2e.py        Automated end-to-end test (real server + two clients)
```

## Running it

macOS note: AirPlay Receiver uses port 5000. If the server or tests hang, turn it off in System Settings → General → AirDrop & Handoff.

Requires Python 3.9+.

```bash
pip install -r requirements.txt
```

**1. Start the server** (on any machine reachable by both clients):

```bash
python3 relay_server.py
```

**2. Start a client in two separate terminals:**

```bash
python3 client.py <server_host> 5000
```

Each client picks a username on startup and publishes its public keys.

**3. Chat:**

```
LIST                          # see who is online
MSG bob hello bob             # send an encrypted message to bob
QUIT
```

Bob sees the decrypted message as `[alice] hello bob`.

## Testing

```bash
python3 test_e2e.py
```

The test starts a real server and two real clients over sockets and verifies:

- a message encrypted by Alice decrypts correctly for Bob;
- the blob carried by the relay contains **no** plaintext;
- a tampered message is rejected (Poly1305 auth tag);
- a message replayed to the wrong recipient is rejected (associated-data binding);
- both parties independently derive the identical X25519 shared key.

## Threat model & honest limitations

This is a learning project. It demonstrates the core E2E building blocks, but it
is **not** a production messenger. Known gaps:

- **Trust-on-first-use key directory.** Clients trust whatever public keys the
  relay hands out. A malicious server could perform a man-in-the-middle attack
  by substituting keys. Real systems add out-of-band key verification (safety
  numbers / QR codes).
- **No forward secrecy / ratcheting.** Keys are long-lived per session; there is
  no Double-Ratchet-style rotation like Signal uses.
- **No persistent identity or offline delivery.** Keys are generated fresh each
  run and messages are only delivered to online users.
- **No message padding**, so ciphertext length leaks approximate message length.

These are documented deliberately — knowing the limits of a design is part of
doing security well.

## License

MIT — see [LICENSE](LICENSE).
