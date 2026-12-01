"""In-process fake crypto server speaking spec v3 framing on 127.0.0.1.

It proves the client and this fake agree; correctness is checked against the
spec vectors in test_vectors.py.
"""
import base64
import json
import os
import socketserver
import struct
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import elgamal_client as ec

GENERIC_ERROR = {"type": "error", "detail": "error processing request"}


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server.fake
        try:
            (hlen,) = struct.unpack(">I", _recv_exact(self.request, 4))
            header = json.loads(_recv_exact(self.request, hlen))
            payload = _recv_exact(self.request, header.get("payload_len", 0))
        except Exception:
            return
        srv.requests.append((header, payload))
        if srv.delay:
            time.sleep(srv.delay)
        try:
            if srv.override is not None:
                data = srv.override(header, payload)
                if data:
                    self.request.sendall(data)
                return
            reply, data = srv.dispatch(header, payload)
            self.request.sendall(ec.build_message(reply, data))
        except OSError:
            pass


class FakeServer:
    def __init__(self, users=("student01",)):
        self.users = set(users)
        self.certs = {}            # cert_username -> raw bytes
        self.next_key = None       # force the key returned by get_key
        self.override = None       # callable(header, payload) -> raw bytes | None
        self.delay = 0
        self.requests = []
        self._srv = None

    def dispatch(self, h, payload):
        if h.get("username") not in self.users:
            return GENERIC_ERROR, b""
        t = h.get("type")
        if t == "get_key":
            key = self.next_key or os.urandom(32)
            return {"type": "key_result", "key": base64.b64encode(key).decode()}, b""
        if t == "decrypt":
            try:
                key = base64.b64decode(h["key"], validate=True)
                if len(key) != 32 or len(payload) < 28:
                    raise ValueError
                return ({"type": "decrypt_result"},
                        AESGCM(key).decrypt(payload[:12], payload[12:], None))
            except (InvalidTag, ValueError, KeyError):
                return GENERIC_ERROR, b""
        if t == "verify_hmac":
            try:
                key = base64.b64decode(h["key"], validate=True)
                mac = base64.b64decode(h["hmac"], validate=True)
                if len(key) != 32 or len(mac) != 32:
                    raise ValueError
            except (ValueError, KeyError):
                return GENERIC_ERROR, b""
            ok = ec.custom_hmac(key, payload) == mac
            return {"type": "verify_result", "result": "VERIFIED" if ok else "FAILED"}, b""
        if t == "get_certificate":
            cu = h.get("cert_username")
            if not isinstance(cu, str) or not ec._CERT_USERNAME_RE.fullmatch(cu):
                return GENERIC_ERROR, b""
            if cu not in self.certs:
                return {"type": "error", "detail": ec.NO_CERT_DETAIL}, b""
            return {"type": "certificate_result"}, self.certs[cu]
        return GENERIC_ERROR, b""

    def start(self):
        class S(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
        self._srv = S(("127.0.0.1", 0), _Handler)
        self._srv.fake = self
        threading.Thread(target=lambda: self._srv.serve_forever(poll_interval=0.01),
                         daemon=True).start()
        return self

    @property
    def port(self):
        return self._srv.server_address[1]

    def conn(self, username="student01"):
        return ec.Conn("127.0.0.1", self.port, username)

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()
