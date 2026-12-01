import base64
import json
import socket
import struct
import unittest

import elgamal_client as ec
from tests.fake_server import FakeServer
from tests.helpers import make_cert

KEY = bytes(range(32))


def raw_reply(header, payload=b"", hlen=None):
    hb = json.dumps(header).encode()
    return struct.pack(">I", len(hb) if hlen is None else hlen) + hb + payload


class OneByteSock:
    def __init__(self, data):
        self.data = data

    def recv(self, n):
        chunk, self.data = self.data[:1], self.data[1:]
        return chunk


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.srv = FakeServer().start()
        self.conn = self.srv.conn()

    def tearDown(self):
        self.srv.stop()

    # --- happy paths ----------------------------------------------------
    def test_get_key(self):
        self.srv.next_key = KEY
        self.assertEqual(ec.cmd_get_key(self.conn), KEY)
        header, payload = self.srv.requests[-1]
        self.assertEqual(header, {"type": "get_key", "username": "student01", "payload_len": 0})

    def test_decrypt_round_trip_and_request_shape(self):
        blob = ec.aes_gcm_encrypt(KEY, b"hello world")
        self.assertEqual(ec.cmd_decrypt(self.conn, KEY, blob), b"hello world")
        header, payload = self.srv.requests[-1]
        self.assertEqual(header["key"], "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
        self.assertEqual(header["payload_len"], len(blob))
        self.assertEqual(payload, blob)

    def test_decrypt_bad_key_is_server_error(self):
        blob = ec.aes_gcm_encrypt(KEY, b"hello world")
        with self.assertRaises(ec.ServerError):
            ec.cmd_decrypt(self.conn, bytes(32), blob)

    def test_verify_verified_and_failed(self):
        mac = ec.custom_hmac(KEY, b"hello world")
        self.assertIs(ec.cmd_verify_hmac(self.conn, KEY, mac, b"hello world"), ec.HmacOutcome.VERIFIED)
        self.assertIs(ec.cmd_verify_hmac(self.conn, KEY, mac, b"hello worle"), ec.HmacOutcome.FAILED)

    def test_failed_is_not_an_exception_but_error_reply_is(self):
        mac = ec.custom_hmac(KEY, b"x")
        ec.cmd_verify_hmac(self.conn, KEY, mac, b"y")           # FAILED: no exception
        with self.assertRaises(ec.ServerError):                  # bad request is an error reply
            ec.cmd_verify_hmac(ec.Conn("127.0.0.1", self.srv.port, "stranger"), KEY, mac, b"y")

    def test_get_certificate(self):
        self.srv.certs["alice"] = make_cert("alice", 5)
        self.assertEqual(ec.cmd_get_certificate(self.conn, "alice"), self.srv.certs["alice"])
        header, _ = self.srv.requests[-1]
        self.assertEqual(header["cert_username"], "alice")
        self.assertEqual(header["username"], "student01")

    def test_no_certificate(self):
        with self.assertRaises(ec.NoCertificateError) as cm:
            ec.cmd_get_certificate(self.conn, "nobody")
        self.assertEqual(cm.exception.detail, "no certificate for that user")

    def test_unknown_user_generic_error(self):
        with self.assertRaises(ec.ServerError) as cm:
            ec.cmd_get_key(ec.Conn("127.0.0.1", self.srv.port, "stranger"))
        self.assertNotIsInstance(cm.exception, ec.NoCertificateError)

    def test_other_error_for_certificate_request(self):
        self.srv.override = lambda h, p: raw_reply({"type": "error", "detail": "error processing request",
                                                     "payload_len": 0})
        with self.assertRaises(ec.ServerError) as cm:
            ec.cmd_get_certificate(self.conn, "alice")
        self.assertNotIsInstance(cm.exception, ec.NoCertificateError)

    # --- reply hardening (N5) ---------------------------------------------
    def expect_protocol_error(self, override, call=None):
        self.srv.override = override
        with self.assertRaises(ec.ProtocolError):
            (call or (lambda: ec.cmd_get_key(self.conn)))()

    def test_malformed_replies(self):
        good_key = base64.b64encode(KEY).decode()
        cases = {
            "header too long": lambda h, p: raw_reply({"type": "key_result"}, hlen=5000),
            "zero header": lambda h, p: struct.pack(">I", 0),
            "not json": lambda h, p: struct.pack(">I", 5) + b"{oops",
            "not utf8": lambda h, p: struct.pack(">I", 2) + b"\xff\xfe",
            "json array": lambda h, p: struct.pack(">I", 2) + b"[]",
            "no type": lambda h, p: raw_reply({"payload_len": 0}),
            "wrong type": lambda h, p: raw_reply({"type": "verify_result", "result": "VERIFIED", "payload_len": 0}),
            "payload on key_result": lambda h, p: raw_reply({"type": "key_result", "key": good_key, "payload_len": 3}, b"abc"),
            "negative payload_len": lambda h, p: raw_reply({"type": "key_result", "key": good_key, "payload_len": -1}),
            "bool payload_len": lambda h, p: raw_reply({"type": "key_result", "key": good_key, "payload_len": True}),
            "string payload_len": lambda h, p: raw_reply({"type": "key_result", "key": good_key, "payload_len": "0"}),
            "error with payload": lambda h, p: raw_reply({"type": "error", "detail": "x", "payload_len": 2}, b"zz"),
            "no key": lambda h, p: raw_reply({"type": "key_result", "payload_len": 0}),
            "key not base64": lambda h, p: raw_reply({"type": "key_result", "key": "!!!", "payload_len": 0}),
            "key wrong length": lambda h, p: raw_reply({"type": "key_result", "key": base64.b64encode(b"short").decode(), "payload_len": 0}),
            "urlsafe key": lambda h, p: raw_reply({"type": "key_result", "key": base64.urlsafe_b64encode(bytes([251]) * 32).decode(), "payload_len": 0}),
        }
        for name, override in cases.items():
            with self.subTest(name):
                self.expect_protocol_error(override)

    def test_oversize_decrypt_payload_rejected(self):
        self.expect_protocol_error(
            lambda h, p: raw_reply({"type": "decrypt_result", "payload_len": ec.MAX_PAYLOAD + 1}),
            lambda: ec.cmd_decrypt(self.conn, KEY, ec.aes_gcm_encrypt(KEY, b"x")))

    def test_oversize_certificate_rejected(self):
        self.expect_protocol_error(
            lambda h, p: raw_reply({"type": "certificate_result", "payload_len": 4097}, b"A" * 4097),
            lambda: ec.cmd_get_certificate(self.conn, "alice"))

    def test_certificate_at_limit_accepted(self):
        self.srv.override = lambda h, p: raw_reply({"type": "certificate_result", "payload_len": 4096}, b"A" * 4096)
        self.assertEqual(len(ec.cmd_get_certificate(self.conn, "alice")), 4096)

    def test_unrecognised_verify_result(self):
        self.expect_protocol_error(
            lambda h, p: raw_reply({"type": "verify_result", "result": "MAYBE", "payload_len": 0}),
            lambda: ec.cmd_verify_hmac(self.conn, KEY, bytes(32), b""))

    def test_truncated_payload_and_header(self):
        self.srv.override = lambda h, p: raw_reply({"type": "decrypt_result", "payload_len": 10}, b"abc")
        with self.assertRaises(ec.NetworkError):
            ec.cmd_decrypt(self.conn, KEY, ec.aes_gcm_encrypt(KEY, b"x"))
        self.srv.override = lambda h, p: struct.pack(">I", 50) + b'{"type":'
        with self.assertRaises(ec.NetworkError):
            ec.cmd_get_key(self.conn)

    def test_connection_closed_without_reply(self):
        self.srv.override = lambda h, p: None
        with self.assertRaises(ec.NetworkError):
            ec.cmd_get_key(self.conn)

    # --- transport ----------------------------------------------------------
    def test_timeout(self):
        self.srv.delay = 1.0
        with self.assertRaises(ec.NetworkError) as cm:
            ec.exchange("127.0.0.1", self.srv.port, {"type": "get_key", "username": "student01"},
                        b"", {"key_result": 0}, read_timeout=0.2)
        self.assertIn("in time", str(cm.exception))

    def test_connection_refused(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(ec.NetworkError):
            ec.cmd_get_key(ec.Conn("127.0.0.1", port, "student01"))

    def test_recv_exact_loops(self):
        self.assertEqual(ec.recv_exact(OneByteSock(b"abcdef"), 6), b"abcdef")
        with self.assertRaises(ec.NetworkError):
            ec.recv_exact(OneByteSock(b"abc"), 6)

    def test_read_reply_one_byte_at_a_time(self):
        data = raw_reply({"type": "decrypt_result", "payload_len": 5}, b"hello")
        header, payload = ec.read_reply(OneByteSock(data), {"decrypt_result": 100})
        self.assertEqual((header["type"], payload), ("decrypt_result", b"hello"))

    def test_request_header_limit_counts_bytes(self):
        with self.assertRaises(ec.ValidationError):
            ec.build_message({"type": "get_key", "username": "u" * 1000})

    def test_build_message_is_big_endian_and_counts_utf8_bytes(self):
        msg = ec.build_message({"type": "get_key", "username": "é"})
        (hlen,) = struct.unpack(">I", msg[:4])
        self.assertEqual(hlen, len(msg) - 4)
        self.assertEqual(msg[:2], b"\x00\x00")


class ValidationTests(unittest.TestCase):
    def test_usernames(self):
        for ok in ("a", "student01", "A.b-c_d", "x" * 32):
            self.assertEqual(ec.validate_username(ok), ok)
        for bad in ("", "x" * 33, "a b", "a/b", "a\n", "é", "a@b"):
            with self.subTest(bad), self.assertRaises(ec.ValidationError):
                ec.validate_username(bad)

    def test_cert_usernames_have_no_dots(self):
        self.assertEqual(ec.validate_cert_username("mperkin2"), "mperkin2")
        for bad in ("", "a.b", "x" * 33, "a b", "a\n"):
            with self.subTest(bad), self.assertRaises(ec.ValidationError):
                ec.validate_cert_username(bad)

    def test_ports(self):
        self.assertEqual(ec.validate_port("8080"), 8080)
        self.assertEqual(ec.validate_port(1), 1)
        self.assertEqual(ec.validate_port("65535"), 65535)
        for bad in ("0", "65536", "-1", "", "abc", "80.5", " ", "١"):
            with self.subTest(bad), self.assertRaises(ec.ValidationError):
                ec.validate_port(bad)

    def test_hosts(self):
        for ok in ("127.0.0.1", "localhost", "crypto.example.edu", "::1", "2001:db8::1", "a-b.c"):
            self.assertEqual(ec.validate_host(ok), ok)
        for bad in ("", " ", "a b", "-a.com", "a..b", "a_b.com", "x" * 300, "http://x", "a/b"):
            with self.subTest(bad), self.assertRaises(ec.ValidationError):
                ec.validate_host(bad)

    def test_check_size(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "big.bin"
            f.write_bytes(b"x" * 11)
            self.assertEqual(ec.check_size(f, 11, "test"), 11)
            with self.assertRaises(ec.ValidationError) as cm:
                ec.check_size(f, 10, "test")
            self.assertIn("big.bin", str(cm.exception))
            self.assertIn("11", str(cm.exception))
            with self.assertRaises(ec.ValidationError):
                ec.check_size(Path(d), 10, "test")
            with self.assertRaises(ec.FileError):
                ec.check_size(Path(d) / "nope", 10, "test")

    def test_limits(self):
        self.assertEqual(ec.MAX_PLAINTEXT, 1_048_548)
        self.assertEqual(ec.MAX_PAYLOAD, 1_048_576)


if __name__ == "__main__":
    unittest.main()
