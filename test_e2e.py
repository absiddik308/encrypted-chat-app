#!/usr/bin/env python3
"""Automated end-to-end test: real server + two real clients over sockets."""
import os, socket, subprocess, sys, time, base64

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import crypto_utils

def readline(f):
    return f.readline().rstrip("\n")

# start the real relay server as a subprocess (listens on port 5000)
srv = subprocess.Popen([sys.executable, "relay_server.py"],
                       cwd=HERE,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.6)

def connect_register(name, ident):
    s = socket.create_connection(("127.0.0.1", 5000))
    f = s.makefile("r", encoding="utf-8")
    readline(f)  # welcome INFO
    s.sendall(f"REGISTER {name} {ident.ed_public_hex()} {ident.x_public_hex()}\n".encode())
    line = readline(f)  # INFO Registered
    assert "Registered" in line, line
    return s, f

alice_id = crypto_utils.Identity()
bob_id = crypto_utils.Identity()

sa, fa = connect_register("alice", alice_id)
sb, fb = connect_register("bob", bob_id)

# alice asks server for bob's keys
sa.sendall(b"KEYS bob\n")
# alice may see a join INFO for bob first; loop until KEYS
while True:
    line = readline(fa)
    if line.startswith("KEYS "):
        _, name, ed_hex, x_hex = line.split()
        break
assert name == "bob"
bob_x = bytes.fromhex(x_hex)
bob_ed = bytes.fromhex(ed_hex)

# alice seals a message to bob
secret_msg = "meet me at 0600, code word: tarzan"
token = crypto_utils.seal(alice_id, bob_x, "alice", "bob", secret_msg)
assert " " not in token, "token must be whitespace-free for the line protocol"
sa.sendall(f"MSG bob {token}\n".encode())

# bob receives FROM alice <token>
while True:
    line = readline(fb)
    if line.startswith("FROM "):
        _, sender, recv_token = line.split(maxsplit=2)
        break
assert sender == "alice"

# PROOF the relay carried ciphertext, not plaintext:
assert secret_msg not in recv_token
raw = base64.b64decode(recv_token)
assert secret_msg.encode() not in raw, "plaintext leaked into the blob!"

# bob verifies + decrypts using alice's public keys
sb.sendall(b"KEYS alice\n")
while True:
    line = readline(fb)
    if line.startswith("KEYS "):
        _, aname, a_ed, a_x = line.split()
        break
plaintext = crypto_utils.open_sealed(bob_id, bytes.fromhex(a_ed), bytes.fromhex(a_x),
                                     "alice", "bob", recv_token)
assert plaintext == secret_msg, (plaintext, secret_msg)
print("PASS 1: bob decrypted alice's message correctly:", repr(plaintext))

# tamper test: flip a byte in the token -> must fail to verify/decrypt
bad = bytearray(base64.b64decode(recv_token))
bad[-1] ^= 0x01
bad_token = base64.b64encode(bytes(bad)).decode()
try:
    crypto_utils.open_sealed(bob_id, bytes.fromhex(a_ed), bytes.fromhex(a_x),
                             "alice", "bob", bad_token)
    print("FAIL: tampered message was accepted!")
    sys.exit(1)
except Exception as e:
    print("PASS 2: tampered message correctly rejected:", type(e).__name__)

# wrong-recipient test: aad binding must reject if recipient name differs
try:
    crypto_utils.open_sealed(bob_id, bytes.fromhex(a_ed), bytes.fromhex(a_x),
                             "alice", "charlie", recv_token)
    print("FAIL: message accepted under wrong recipient binding!")
    sys.exit(1)
except Exception as e:
    print("PASS 3: wrong-recipient binding correctly rejected:", type(e).__name__)

# shared-key symmetry sanity
k1 = crypto_utils.derive_shared_key(alice_id.x_private, bob_id.x_public_bytes())
k2 = crypto_utils.derive_shared_key(bob_id.x_private, alice_id.x_public_bytes())
assert k1 == k2
print("PASS 4: X25519 both sides derived identical shared key")

srv.terminate()
print("\nALL TESTS PASSED")
