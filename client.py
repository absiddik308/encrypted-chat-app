#!/usr/bin/env python3
"""
client.py
=========

End-to-end encrypted chat client.

On startup the client generates a fresh cryptographic identity (an Ed25519
signing key pair + an X25519 key-agreement key pair) and publishes only the
PUBLIC halves to the relay. Private keys never leave this process.

To message someone, the client:
  1. fetches the recipient's public keys from the relay (KEYS command),
  2. derives a shared secret with X25519 ECDH,
  3. encrypts + signs the message (see crypto_utils.seal),
  4. sends the resulting opaque token through the relay.

Incoming messages are verified (signature) and decrypted locally. The relay
only ever handles ciphertext.

Usage:
    python3 client.py <server_host> <server_port>

Once connected:
    LIST                       list who is online
    MSG <recipient> <message>  send an encrypted message
    QUIT                       leave
"""

import socket
import threading
import sys

import crypto_utils


class Client:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.username = None

        # Our own key pairs (private keys stay here, in memory, only).
        self.identity = crypto_utils.Identity()

        # Known peers: name -> {"ed": bytes, "x": bytes}
        self.peers = {}
        # Messages waiting on a key lookup before we can act on them.
        self.pending_out = {}   # name -> [plaintext, ...]  (we want to send)
        self.pending_in = {}    # name -> [token, ...]      (we want to read)

        self.state_lock = threading.Lock()   # guards peers / pending_*
        self.send_lock = threading.Lock()    # serializes socket writes

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    # -- low-level send ------------------------------------------------------
    def _send_line(self, line: str):
        with self.send_lock:
            self.sock.sendall((line + "\n").encode("utf-8"))

    # -- connect + register --------------------------------------------------
    def connect(self):
        print(f"[System] Connecting to {self.host}:{self.port} ...")
        self.sock.connect((self.host, self.port))
        print("[System] Connected.")

    def register(self, username):
        self.username = username
        # Publish our PUBLIC keys only.
        self._send_line(
            f"REGISTER {username} {self.identity.ed_public_hex()} {self.identity.x_public_hex()}"
        )

    # -- outgoing messages ---------------------------------------------------
    def send_message(self, recipient, message):
        with self.state_lock:
            have_keys = recipient in self.peers
            if not have_keys:
                # Stash the message and go fetch the recipient's keys first.
                self.pending_out.setdefault(recipient, []).append(message)
        if have_keys:
            self._seal_and_send(recipient, message)
        else:
            self._send_line(f"KEYS {recipient}")

    def _seal_and_send(self, recipient, message):
        peer = self.peers[recipient]
        token = crypto_utils.seal(
            self.identity, peer["x"], self.username, recipient, message
        )
        self._send_line(f"MSG {recipient} {token}")

    # -- incoming handling ---------------------------------------------------
    def _handle_keys(self, name, ed_hex, x_hex):
        with self.state_lock:
            self.peers[name] = {"ed": bytes.fromhex(ed_hex), "x": bytes.fromhex(x_hex)}
            out_waiting = self.pending_out.pop(name, [])
            in_waiting = self.pending_in.pop(name, [])

        # Now that we have their keys, flush anything that was waiting.
        for message in out_waiting:
            self._seal_and_send(name, message)
        for token in in_waiting:
            self._read_token(name, token)

    def _handle_from(self, sender, token):
        with self.state_lock:
            have_keys = sender in self.peers
            if not have_keys:
                self.pending_in.setdefault(sender, []).append(token)
        if have_keys:
            self._read_token(sender, token)
        else:
            self._send_line(f"KEYS {sender}")

    def _read_token(self, sender, token):
        peer = self.peers[sender]
        try:
            message = crypto_utils.open_sealed(
                self.identity, peer["ed"], peer["x"],
                sender, self.username, token,
            )
            print(f"\n[{sender}] {message}")
        except Exception as e:
            print(f"\n[System] WARNING: could not verify/decrypt message from {sender}: {e}")
        print("> ", end="", flush=True)

    # -- background receive loop ---------------------------------------------
    def recv_loop(self):
        try:
            conn_file = self.sock.makefile("r", encoding="utf-8")
            for line in conn_file:
                line = line.rstrip("\n")
                if not line:
                    continue
                parts = line.split(maxsplit=2)
                tag = parts[0].upper()

                if tag == "FROM" and len(parts) == 3:
                    self._handle_from(parts[1], parts[2])
                elif tag == "KEYS" and len(parts) == 3:
                    # KEYS <name> "<ed_hex> <x_hex>"
                    name = parts[1]
                    ed_hex, _, x_hex = parts[2].partition(" ")
                    self._handle_keys(name, ed_hex, x_hex)
                else:
                    # INFO / ERROR / USERLIST -> just show them.
                    print(f"\n{line}")
                    print("> ", end="", flush=True)
        except Exception as e:
            print(f"\n[System] Receive error: {e}")
        finally:
            print("\n[System] Disconnected from server.")
            try:
                self.sock.close()
            except Exception:
                pass

    # -- foreground input loop ----------------------------------------------
    def input_loop(self):
        try:
            while True:
                raw = input("> ").strip()
                if not raw:
                    continue
                if raw.lower() in {"/quit", "quit", "exit"}:
                    self._send_line("QUIT")
                    break

                parts = raw.split(maxsplit=2)
                cmd = parts[0].upper()

                if cmd == "MSG" and len(parts) == 3:
                    self.send_message(parts[1], parts[2])
                elif cmd == "LIST":
                    self._send_line("LIST")
                else:
                    print("[System] Commands: LIST | MSG <recipient> <message> | QUIT")
        except (EOFError, KeyboardInterrupt):
            print("\n[System] Exiting...")
            try:
                self._send_line("QUIT")
            except Exception:
                pass
        finally:
            try:
                self.sock.close()
            except Exception:
                pass


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 client.py <server_host> <server_port>")
        sys.exit(1)

    client = Client(sys.argv[1], int(sys.argv[2]))
    client.connect()

    username = input("Choose a username: ").strip()
    client.register(username)

    t = threading.Thread(target=client.recv_loop, daemon=True)
    t.start()

    client.input_loop()


if __name__ == "__main__":
    main()
