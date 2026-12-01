import hashlib
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import elgamal_client as ec
from tests.helpers import real_ca

KEY = bytes(range(32))


class Vectors(unittest.TestCase):
    def test_framing(self):
        self.assertTrue(ec.check_framing_vector())

    def test_aes_vector(self):
        self.assertTrue(ec.check_aes_vector())
        blob = ec.aes_gcm_encrypt(KEY, b"hello world", bytes(range(12)))
        self.assertEqual(len(blob), 39)
        self.assertEqual(AESGCM(KEY).decrypt(blob[:12], blob[12:], None), b"hello world")

    def test_aes_fresh_nonce_and_sizes(self):
        self.assertNotEqual(ec.aes_gcm_encrypt(KEY, b"x")[:12], ec.aes_gcm_encrypt(KEY, b"x")[:12])
        self.assertEqual(len(ec.aes_gcm_encrypt(KEY, b"abc")), 3 + 28)
        self.assertEqual(len(ec.aes_gcm_encrypt(KEY, b"")), 28)

    def test_hmac_vectors(self):
        self.assertTrue(ec.check_hmac_vectors())
        self.assertEqual(ec.custom_hmac(KEY, b"hello world").hex(),
                         "585c65e6deb8b876ed74222c5964060e707192df8ce9b91b6198de173fbfff2e")
        self.assertEqual(ec.custom_hmac(KEY, b"").hex(),
                         "bb7a30c41398c718904264ee91bc9ea48a36493f9e5a5577f53a1408a6ffa5b3")

    def test_hmac_is_not_standard(self):
        import hmac as std   # only in a test, to prove the client differs from RFC 2104
        std_mac = std.new(KEY, b"hello world", hashlib.sha256).hexdigest()
        self.assertEqual(std_mac, "411b9a51e8565e1fc79643b2a6c4672f4a3c3e573c33d0995a08748cb6128e8e")
        self.assertNotEqual(ec.custom_hmac(KEY, b"hello world").hex(), std_mac)

    def test_cert_vector_with_real_ca(self):
        self.assertEqual(len(ec.TEST_CERT), 501)
        self.assertTrue(ec.check_cert_vector(real_ca()))

    def test_real_ca_loads(self):
        ca = real_ca()
        self.assertEqual((ca.p, ca.alpha), (4294967291, 1000005))

    def test_module_does_not_use_hmac_module(self):
        with open(ec.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("import hmac", src)
        self.assertNotIn("hexdigest", src)


if __name__ == "__main__":
    unittest.main()
