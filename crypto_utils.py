#!/usr/bin/env python3
"""
crypto_utils.py
===============

All cryptography for the end-to-end encrypted chat app lives here.

The design in one paragraph
---------------------------
Every user has two long-term key pairs:

  * an **Ed25519** key pair  -> used to SIGN messages (proves "I really sent this")
  * an **X25519**  key pair  -> used for KEY AGREEMENT (lets two users derive a
                                 shared secret without ever sending it)

When Alice wants to message Bob:

  1. Alice + Bob each know the other's PUBLIC keys (published via the relay).
  2. Alice runs X25519 ECDH( her_private , Bob_public ) -> a raw shared secret.
     Bob runs   X25519 ECDH( his_private , Alice_public ) -> the SAME secret.
     (This is the magic of Diffie-Hellman: both sides land on the same value.)
  3. That raw secret is stretched through HKDF-SHA256 into a clean 32-byte key.
  4. Alice encrypts the message with ChaCha20-Poly1305 (authenticated encryption)
     under that key, using a fresh random 96-bit nonce.
  5. Alice SIGNS the ciphertext with her Ed25519 key so Bob can verify it was
     really her and that nobody tampered with it.

The relay server only ever sees the ciphertext blob. It cannot read messages.
That is what makes this *end-to-end* encrypted rather than just "encrypted in
transit."

Primitives used (all industry standard, all from the `cryptography` library):
  * X25519            - elliptic-curve Diffie-Hellman key agreement
  * Ed25519           - digital signatures
  * HKDF-SHA256       - key derivation function
  * ChaCha20-Poly1305 - AEAD (encryption + built-in integrity/auth tag)
"""

import os

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidSignature


# The HKDF "info" string ties the derived key to this application + version.
# Both sides must use the exact same value or they will derive different keys.
HKDF_INFO = b"e2e-chat-app v1 x25519->chacha20poly1305"

# ChaCha20-Poly1305 uses a 96-bit (12-byte) nonce. It must be UNIQUE per message
# under a given key. We generate it randomly for every message.
NONCE_SIZE = 12


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------
class Identity:
    """
    A user's complete set of key pairs.

    Holds both PRIVATE keys (kept secret, never leave this machine) and exposes
    the matching PUBLIC keys (safe to share via the relay).
    """

    def __init__(self):
        # Long-term signing identity.
        self.ed_private = Ed25519PrivateKey.generate()
        # Key-agreement key pair.
        self.x_private = X25519PrivateKey.generate()

    # -- Public keys as raw bytes (32 bytes each), for sending over the wire --
    def ed_public_bytes(self) -> bytes:
        return self.ed_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def x_public_bytes(self) -> bytes:
        return self.x_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def ed_public_hex(self) -> str:
        return self.ed_public_bytes().hex()

    def x_public_hex(self) -> str:
        return self.x_public_bytes().hex()


# ---------------------------------------------------------------------------
# Key agreement: turn (my private key + their public key) into a shared AES key
# ---------------------------------------------------------------------------
def derive_shared_key(my_x_private: X25519PrivateKey, their_x_public_bytes: bytes) -> bytes:
    """
    Perform X25519 ECDH and run the result through HKDF to get a 32-byte key.

    Because ECDH is symmetric, both the sender and the recipient compute the
    identical 32-byte key without ever transmitting it.
    """
    their_public = X25519PublicKey.from_public_bytes(their_x_public_bytes)

    # Raw Diffie-Hellman shared secret (do NOT use this directly as a key).
    shared_secret = my_x_private.exchange(their_public)

    # HKDF turns the raw secret into a uniformly-random 32-byte key.
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HKDF_INFO,
    ).derive(shared_secret)

    return derived


# ---------------------------------------------------------------------------
# Authenticated encryption (ChaCha20-Poly1305)
# ---------------------------------------------------------------------------
def encrypt(key: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
    """
    Encrypt `plaintext` and return: nonce (12 bytes) || ciphertext+tag.

    `associated_data` is authenticated but NOT encrypted. We bind the sender
    and recipient names into it so a message can't be silently redirected.
    """
    aead = ChaCha20Poly1305(key)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = aead.encrypt(nonce, plaintext, associated_data)
    return nonce + ciphertext


def decrypt(key: bytes, blob: bytes, associated_data: bytes) -> bytes:
    """
    Reverse of `encrypt`. Raises if the tag or associated data don't match
    (i.e. the message was tampered with or the wrong key was used).
    """
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    aead = ChaCha20Poly1305(key)
    return aead.decrypt(nonce, ciphertext, associated_data)


# ---------------------------------------------------------------------------
# Signatures (Ed25519)
# ---------------------------------------------------------------------------
def sign(ed_private: Ed25519PrivateKey, data: bytes) -> bytes:
    """Produce a 64-byte Ed25519 signature over `data`."""
    return ed_private.sign(data)


def verify(ed_public_bytes: bytes, signature: bytes, data: bytes) -> bool:
    """
    Return True if `signature` is a valid Ed25519 signature of `data` under the
    given public key, False otherwise.
    """
    public_key = Ed25519PublicKey.from_public_bytes(ed_public_bytes)
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------------------
# Message envelope: pack everything into ONE base64 token for the line protocol
# ---------------------------------------------------------------------------
# The relay speaks a simple line-based text protocol, so an encrypted message
# has to travel as a single whitespace-free token. We therefore pack:
#
#     signature (64 bytes) || nonce+ciphertext+tag
#
# and base64-encode the whole thing. `associated_data` (which binds the sender
# and recipient identities) is recomputed by the recipient, not transmitted.

import base64


def seal(identity: "Identity", their_x_public_bytes: bytes,
         sender: str, recipient: str, message: str) -> str:
    """
    Encrypt + sign `message` from `sender` to `recipient`.
    Returns a base64 ASCII token safe to put in the line protocol.
    """
    key = derive_shared_key(identity.x_private, their_x_public_bytes)
    aad = f"{sender}->{recipient}".encode("utf-8")
    encrypted = encrypt(key, message.encode("utf-8"), aad)
    signature = sign(identity.ed_private, aad + encrypted)
    return base64.b64encode(signature + encrypted).decode("ascii")


def open_sealed(identity: "Identity", their_ed_public_bytes: bytes,
                their_x_public_bytes: bytes, sender: str, recipient: str,
                token: str) -> str:
    """
    Verify + decrypt a token produced by `seal`.
    Raises ValueError if the signature is invalid or decryption fails.
    """
    raw = base64.b64decode(token.encode("ascii"))
    signature, encrypted = raw[:64], raw[64:]
    aad = f"{sender}->{recipient}".encode("utf-8")

    if not verify(their_ed_public_bytes, signature, aad + encrypted):
        raise ValueError("signature verification failed (message not authentic)")

    key = derive_shared_key(identity.x_private, their_x_public_bytes)
    plaintext = decrypt(key, encrypted, aad)
    return plaintext.decode("utf-8")
