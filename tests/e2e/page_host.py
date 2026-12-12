#!/usr/bin/env python3
"""Minimal KB-Desk *host* stub for the page-interop test.

Performs the host side of the protocol-v2 handshake exactly like
`kbdesk_core::crypto::host_handshake` (Hello -> KeyExchangeReply with
key-confirmation -> verify viewer confirmation -> encrypted AuthResult),
using the Python reference crypto in kb_crypto.py — the same implementation
pinned to the Rust test vectors. Then exchanges a few encrypted frames.

Speaks the framed protocol (u32be length | u8 kind | payload) on plain TCP
for test simplicity; the interop under test is the end-to-end session layer,
which is transport-independent by design.

Prints "READY <port>" once listening; "HOST-OK" on success. Used by
tests/js/page-interop.test.cjs, which drives the *browser page's* code path
(crates/kbdesk-web/web/crypto.js, loaded with browser semantics) against it.
"""
import json
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kb_crypto as kb

HOST_ID = "544228382"
PASSWORD = "interop-test-password"

KIND_CONTROL = 1
KIND_VIDEO = 2


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("peer closed the connection")
        buf += chunk
    return buf


def recv_packet(sock):
    (ln,) = struct.unpack(">I", recv_exact(sock, 4))
    kind = recv_exact(sock, 1)[0]
    return kind, recv_exact(sock, ln - 1)


def send_packet(sock, kind, payload):
    sock.sendall(struct.pack(">I", len(payload) + 1) + bytes([kind]) + payload)


def send_ctl(sock, obj):
    send_packet(sock, KIND_CONTROL, json.dumps(obj).encode())


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    print("READY %d" % srv.getsockname()[1], flush=True)

    conn, _ = srv.accept()
    with conn:
        # 1. viewer Hello -> host Hello (same as host_handshake)
        _, payload = recv_packet(conn)
        hello = json.loads(payload)
        assert hello["Hello"]["role"] == "Viewer", hello
        send_ctl(conn, {"Hello": {"version": 2, "role": "Host", "id": HOST_ID}})

        # 2. KeyExchangeInit -> KeyExchangeReply (+ host confirmation)
        _, payload = recv_packet(conn)
        init = json.loads(payload)["KeyExchangeInit"]
        client_pub = bytes.fromhex(init["pubkey"])
        client_nonce = bytes.fromhex(init["nonce"])
        host_secret, host_pub = kb.generate_keypair()
        host_nonce = os.urandom(16)
        session = kb.derive_session(
            host_secret, client_pub, client_pub, host_pub,
            client_nonce, host_nonce, HOST_ID, PASSWORD, False,
        )
        send_ctl(conn, {
            "KeyExchangeReply": {
                "pubkey": host_pub.hex(),
                "nonce": host_nonce.hex(),
                "confirm": session.my_confirm.hex(),
            }
        })

        # 3. KeyExchangeFinish -> verify viewer confirmation
        _, payload = recv_packet(conn)
        finish = json.loads(payload)["KeyExchangeFinish"]
        if not kb.ct_eq(bytes.fromhex(finish["confirm"]), session.peer_confirm):
            print("FAIL: viewer confirmation mismatch", flush=True)
            return 1

        # 4. first encrypted frame: AuthResult(ok) — like the real host
        send_packet(conn, KIND_CONTROL, session.send.encrypt(
            KIND_CONTROL, json.dumps({"AuthResult": {"ok": True, "reason": "ok"}}).encode()))

        # 5. encrypted StartStream in
        kind, wire = recv_packet(conn)
        pt = json.loads(session.recv.decrypt(kind, wire))
        assert pt.get("StartStream", {}).get("quality") == 70, pt

        # 6. encrypted video frame out (u16be w | u16be h | u8 monitor | jpeg)
        video = struct.pack(">HHB", 320, 200, 0) + b"\xff\xd8FAKEJPEG\xff\xd9"
        send_packet(conn, KIND_VIDEO, session.send.encrypt(KIND_VIDEO, video))

        # 7. encrypted Input(MouseMove) in
        kind, wire = recv_packet(conn)
        pt = json.loads(session.recv.decrypt(kind, wire))
        assert pt["Input"]["MouseMove"] == {"x": 10, "y": 20}, pt

        # 8. encrypted Ping -> Pong
        kind, wire = recv_packet(conn)
        pt = json.loads(session.recv.decrypt(kind, wire))
        send_packet(conn, KIND_CONTROL, session.send.encrypt(
            KIND_CONTROL, json.dumps({"Pong": pt["Ping"]}).encode()))

    print("HOST-OK", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # surface the reason instead of a bare traceback
        print("FAIL: %r" % (exc,), flush=True)
        sys.exit(1)
