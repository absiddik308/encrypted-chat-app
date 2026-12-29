#!/usr/bin/env python3
"""
relay_server.py
===============

A centralized chat *relay* server.

IMPORTANT: this server is deliberately "dumb." It does two jobs:

  1. Acts as a public-key directory: it stores each user's published public keys
     (Ed25519 for signatures, X25519 for key agreement) and hands them out on
     request.
  2. Relays encrypted message blobs from one user to another.

The server NEVER sees message plaintext and NEVER holds any private key.
Even a fully compromised server cannot read messages -- that is the whole point
of end-to-end encryption. The server only ever moves around opaque base64 tokens.

Protocol (line-based, UTF-8)
----------------------------
Client -> Server:
    REGISTER <username> <ed_pub_hex> <x_pub_hex>
    KEYS <username>
    LIST
    MSG <recipient> <base64_token>
    QUIT

Server -> Client:
    INFO <text>
    ERROR <text>
    USERLIST <u1> <u2> ...
    KEYS <username> <ed_pub_hex> <x_pub_hex>
    FROM <sender> <base64_token>
"""

import socket
import threading

HOST = "0.0.0.0"   # listen on all interfaces
PORT = 5000

# username -> {"sock": socket, "ed_pub": hex, "x_pub": hex}
clients = {}
clients_lock = threading.Lock()


def broadcast_info(msg: str):
    """Send an INFO line to every connected client."""
    with clients_lock:
        for entry in clients.values():
            try:
                entry["sock"].sendall(f"INFO {msg}\n".encode("utf-8"))
            except Exception:
                pass


def handle_client(conn: socket.socket, addr):
    username = None
    try:
        conn_file = conn.makefile("r", encoding="utf-8")

        # --- Registration phase --------------------------------------------
        conn.sendall(b"INFO Welcome. Register with: REGISTER <name> <ed_pub_hex> <x_pub_hex>\n")

        line = conn_file.readline()
        if not line:
            return

        parts = line.strip().split()
        # REGISTER requires exactly: cmd, name, ed_pub, x_pub
        if len(parts) != 4 or parts[0].upper() != "REGISTER":
            conn.sendall(b"ERROR First command must be: REGISTER <name> <ed_pub_hex> <x_pub_hex>\n")
            return

        requested_name, ed_pub, x_pub = parts[1], parts[2], parts[3]
        if not requested_name:
            conn.sendall(b"ERROR Username cannot be empty.\n")
            return

        with clients_lock:
            if requested_name in clients:
                conn.sendall(b"ERROR Username already in use.\n")
                return
            clients[requested_name] = {"sock": conn, "ed_pub": ed_pub, "x_pub": x_pub}
            username = requested_name

        conn.sendall(f"INFO Registered as {username}\n".encode("utf-8"))
        broadcast_info(f"{username} has joined the chat.")

        # --- Command loop ---------------------------------------------------
        for line in conn_file:
            line = line.strip()
            if not line:
                continue

            parts = line.split(maxsplit=2)
            cmd = parts[0].upper()

            if cmd == "LIST":
                with clients_lock:
                    names = " ".join(sorted(clients.keys()))
                conn.sendall(f"USERLIST {names}\n".encode("utf-8"))

            elif cmd == "KEYS":
                # Return a user's published public keys so the caller can
                # encrypt to / verify signatures from that user.
                if len(parts) < 2:
                    conn.sendall(b"ERROR Usage: KEYS <username>\n")
                    continue
                target = parts[1]
                with clients_lock:
                    entry = clients.get(target)
                if entry is None:
                    conn.sendall(f"ERROR No such user: {target}\n".encode("utf-8"))
                    continue
                conn.sendall(
                    f"KEYS {target} {entry['ed_pub']} {entry['x_pub']}\n".encode("utf-8")
                )

            elif cmd == "MSG":
                # parts = [MSG, recipient, base64_token]
                if len(parts) < 3:
                    conn.sendall(b"ERROR Usage: MSG <recipient> <token>\n")
                    continue
                recipient, token = parts[1], parts[2]

                with clients_lock:
                    target = clients.get(recipient)

                if target is None:
                    conn.sendall(f"ERROR No such user: {recipient}\n".encode("utf-8"))
                    continue

                try:
                    # Relay the OPAQUE token as-is. The server has no key and
                    # cannot read it.
                    target["sock"].sendall(
                        f"FROM {username} {token}\n".encode("utf-8")
                    )
                except Exception:
                    conn.sendall(b"ERROR Failed to deliver message.\n")

            elif cmd == "QUIT":
                conn.sendall(b"INFO Goodbye.\n")
                break

            else:
                conn.sendall(b"ERROR Unknown command.\n")

    except Exception as e:
        print(f"[Server] Error with client {addr}: {e}")
    finally:
        if username is not None:
            with clients_lock:
                if clients.get(username, {}).get("sock") is conn:
                    del clients[username]
            broadcast_info(f"{username} has left the chat.")
        try:
            conn.close()
        except Exception:
            pass


def main():
    print(f"[Server] Starting relay server on {HOST}:{PORT}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        print("[Server] Listening for connections...")
        while True:
            conn, addr = s.accept()
            print(f"[Server] New connection from {addr}")
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()


if __name__ == "__main__":
    main()
