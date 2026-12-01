"""El Gamal encryption of generated / existing AES keys, and AES-GCM key sources (E4, A1, A2a, A5)."""
import base64
import os
import secrets
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import elgamal_client as ec
from tests.fake_server import FakeServer
from tests.helpers import make_cert, make_session

P, ALPHA = ec.EXPECTED_P, ec.EXPECTED_ALPHA
A = 99991
BETA = pow(ALPHA, A, P)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.srv = FakeServer().start()
        self.conn = self.srv.conn()
        self.s = make_session(self.tmp)

    def tearDown(self):
        self.srv.stop()
        self._tmp.cleanup()

    def write(self, name, data):
        p = self.tmp / name
        p.write_bytes(data)
        return p

    def outputs(self):
        return sorted(os.listdir(self.s.out_dir))


class ElGamalKeySources(Base):
    def verified_recipient(self, user="alice"):
        self.srv.certs[user] = make_cert(user, BETA)
        ec.fetch_and_verify_certificate(self.s, self.conn, user, "recipient")

    def decrypt_back(self, user):
        self.srv.certs.setdefault(user, make_cert(user, BETA))
        ec.fetch_and_verify_certificate(self.s, self.conn, user, "own", approved=[self.s.cert_path(user)])
        priv = self.write("private_key.txt", str(A).encode())
        ec.decrypt_elgamal_key(self.s, self.s.out_dir / f"{user}_encrypted_aes_key.txt", priv)
        return self.s.recovered_key_b64

    def test_generated_key_file_names_and_content(self):
        self.verified_recipient()
        res = ec.encrypt_aes_key_for_recipient(self.s, "alice")
        self.assertEqual(self.outputs(), ["alice_encrypted_aes_key.txt", "alice_original_aes.key"])
        original = (self.s.out_dir / "alice_original_aes.key").read_bytes()
        self.assertEqual(len(original), 44)
        self.assertNotIn(b"\n", original)
        self.assertEqual(len(base64.b64decode(original, validate=True)), 32)
        cipher = (self.s.out_dir / "alice_encrypted_aes_key.txt").read_bytes()
        self.assertEqual(cipher.count(b"\r\n"), 11)
        self.assertEqual(len(cipher), 11 * 14)
        self.assertEqual(sorted(p.name for p in res.paths),
                         ["alice_encrypted_aes_key.txt", "alice_original_aes.key"])
        self.assertEqual(self.decrypt_back("alice"), original)

    def test_old_file_names_are_gone(self):
        self.verified_recipient()
        ec.encrypt_aes_key_for_recipient(self.s, "alice")
        names = self.outputs()
        self.assertNotIn("aes_key_b64.txt", names)
        self.assertFalse(any(n.startswith("elgamal_encoded") for n in names))

    def test_names_come_from_certificate_username(self):
        self.assertEqual([p.name for p in ec.elgamal_output_paths(self.s, "mperkin2")],
                         ["mperkin2_original_aes.key", "mperkin2_encrypted_aes_key.txt"])
        for bad in ("../x", "a.b", "", "a b"):
            with self.subTest(bad), self.assertRaises(ec.ValidationError):
                ec.elgamal_output_paths(self.s, bad)

    def test_existing_key_is_encrypted_and_recovered(self):
        key = secrets.token_bytes(32)
        src = self.write("mykey.key", base64.b64encode(key) + b"\r\n")      # trailing newline tolerated
        before = src.read_bytes()
        self.verified_recipient()
        res = ec.encrypt_aes_key_for_recipient(self.s, "alice", key_file=src)
        self.assertIn("existing key", res.message)
        original = (self.s.out_dir / "alice_original_aes.key").read_bytes()
        self.assertEqual(original, base64.b64encode(key))                    # exactly 44, no newline
        self.assertEqual(len(original), 44)
        self.assertEqual(src.read_bytes(), before)                           # input file never modified
        self.assertEqual(self.decrypt_back("alice"), base64.b64encode(key))  # round trip gives that key

    def test_existing_key_uses_the_same_encryption(self):
        key = bytes(range(32))
        src = self.write("k.key", base64.b64encode(key))
        self.verified_recipient()
        ec.encrypt_aes_key_for_recipient(self.s, "alice", key_file=src)
        raw = (self.s.out_dir / "alice_encrypted_aes_key.txt").read_bytes()
        pairs = ec.parse_ciphertext_file(raw, P)
        self.assertEqual(ec.elgamal_decrypt_pairs(pairs, P, A), b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")

    def test_existing_key_encryptions_use_fresh_exponents(self):
        src = self.write("k.key", base64.b64encode(bytes(32)))
        self.verified_recipient()
        ec.encrypt_aes_key_for_recipient(self.s, "alice", key_file=src)
        first = (self.s.out_dir / "alice_encrypted_aes_key.txt").read_bytes()
        out = [self.s.out_dir / "alice_original_aes.key", self.s.out_dir / "alice_encrypted_aes_key.txt"]
        ec.encrypt_aes_key_for_recipient(self.s, "alice", approved=out, key_file=src)
        self.assertNotEqual(first, (self.s.out_dir / "alice_encrypted_aes_key.txt").read_bytes())

    def test_invalid_key_files_write_nothing(self):
        self.verified_recipient()
        good = base64.b64encode(bytes(32))
        cases = {
            "short": base64.b64encode(bytes(31)), "long": base64.b64encode(bytes(33)),
            "junk": b"not base64 at all", "empty": b"", "urlsafe": base64.urlsafe_b64encode(bytes([251]) * 32),
            "no padding": good[:-1], "two lines": good + b"\r\n" + good, "binary": bytes(range(32)),
            "hex": bytes(32).hex().encode(), "huge": b"A" * 5000,
        }
        for name, content in cases.items():
            with self.subTest(name), self.assertRaises(ec.ValidationError):
                ec.encrypt_aes_key_for_recipient(self.s, "alice", key_file=self.write(name + ".key", content))
        with self.assertRaises(ec.FileError):
            ec.encrypt_aes_key_for_recipient(self.s, "alice", key_file=self.tmp / "missing.key")
        with self.assertRaises(ec.ValidationError):
            ec.encrypt_aes_key_for_recipient(self.s, "alice", key_file=self.tmp)       # a folder
        self.assertEqual(self.outputs(), [])

    def test_certificate_still_required_for_existing_key(self):
        src = self.write("k.key", base64.b64encode(bytes(32)))
        with self.assertRaises(ec.ValidationError):
            ec.encrypt_aes_key_for_recipient(self.s, "alice", key_file=src)
        self.assertEqual(self.outputs(), [])

    def test_overwrite_needs_confirmation_for_both_files(self):
        self.verified_recipient()
        orig, enc = ec.elgamal_output_paths(self.s, "alice")
        for existing in (orig, enc):
            with self.subTest(existing.name):
                for f in (orig, enc):
                    f.unlink(missing_ok=True)
                existing.write_bytes(b"precious")
                with self.assertRaises(ec.FileError):
                    ec.encrypt_aes_key_for_recipient(self.s, "alice")
                self.assertEqual(existing.read_bytes(), b"precious")
                self.assertEqual(len(self.outputs()), 1)
                ec.encrypt_aes_key_for_recipient(self.s, "alice", approved=[existing])
                self.assertEqual(len(self.outputs()), 2)

    def test_reencrypting_a_previous_original_key_file(self):
        self.verified_recipient()
        ec.encrypt_aes_key_for_recipient(self.s, "alice")
        orig, enc = ec.elgamal_output_paths(self.s, "alice")
        key_before = orig.read_bytes()
        ec.encrypt_aes_key_for_recipient(self.s, "alice", approved=[orig, enc], key_file=orig)
        self.assertEqual(orig.read_bytes(), key_before)                      # same key, same bytes
        self.assertEqual(self.decrypt_back("alice"), key_before)


class AesKeySources(Base):
    def enc_path(self, name="report.txt"):
        return self.s.out_dir / (name + ".enc")

    def test_server_key_writes_key_and_enc(self):
        src = self.write("report.txt", b"data")
        ec.get_aes_key(self.s, self.conn)
        res = ec.encrypt_file(self.s, src, self.enc_path())
        self.assertEqual(self.outputs(), ["report.txt.enc", "report.txt.key"])
        self.assertFalse(self.s.aes_key.present)
        self.assertEqual(sorted(p.name for p in res.paths), ["report.txt.enc", "report.txt.key"])

    def test_existing_key_writes_only_enc(self):
        key = secrets.token_bytes(32)
        keyfile = self.write("existing.key", base64.b64encode(key) + b"\n")
        before = keyfile.read_bytes()
        src = self.write("report.txt", b"plain \r\n data")
        res = ec.encrypt_file(self.s, src, self.enc_path(), key_file=keyfile)
        self.assertEqual(self.outputs(), ["report.txt.enc"])                 # no new key file
        self.assertEqual(res.paths, [self.enc_path()])
        blob = self.enc_path().read_bytes()
        self.assertEqual(len(blob), len(b"plain \r\n data") + 28)
        self.assertEqual(AESGCM(key).decrypt(blob[:12], blob[12:], None), b"plain \r\n data")
        self.assertEqual(keyfile.read_bytes(), before)                       # key file untouched
        self.assertEqual(src.read_bytes(), b"plain \r\n data")

    def test_existing_key_does_not_touch_held_server_key(self):
        ec.get_aes_key(self.s, self.conn)
        keyfile = self.write("existing.key", base64.b64encode(bytes(32)))
        ec.encrypt_file(self.s, self.write("a.txt", b"x"), self.enc_path("a.txt"), key_file=keyfile)
        self.assertTrue(self.s.aes_key.present)                              # still held, not consumed

    def test_existing_key_needs_no_server_key_or_network(self):
        keyfile = self.write("existing.key", base64.b64encode(bytes(32)))
        self.srv.stop()                                                      # no server at all
        ec.encrypt_file(self.s, self.write("a.txt", b"x"), self.enc_path("a.txt"), key_file=keyfile)
        self.assertEqual(self.outputs(), ["a.txt.enc"])
        self.srv = FakeServer().start()                                      # so tearDown can stop it

    def test_existing_key_is_reusable(self):
        keyfile = self.write("existing.key", base64.b64encode(bytes(range(32))))
        for name in ("a.txt", "b.txt"):
            ec.encrypt_file(self.s, self.write(name, name.encode()), self.enc_path(name), key_file=keyfile)
        self.assertEqual(self.outputs(), ["a.txt.enc", "b.txt.enc"])

    def test_fresh_nonce_with_existing_key(self):
        keyfile = self.write("existing.key", base64.b64encode(bytes(32)))
        src = self.write("a.txt", b"same")
        nonces = set()
        for i in range(3):
            out = self.s.out_dir / f"a{i}.enc"
            ec.encrypt_file(self.s, src, out, key_file=keyfile)
            nonces.add(out.read_bytes()[:12])
        self.assertEqual(len(nonces), 3)

    def test_existing_key_round_trip_through_server_decrypt(self):
        keyfile = self.write("existing.key", base64.b64encode(bytes(range(32))))
        src = self.write("report.txt", b"round trip")
        ec.encrypt_file(self.s, src, self.enc_path(), key_file=keyfile)
        out = self.tmp / "restored.txt"
        ec.decrypt_file(self.s, self.conn, self.enc_path(), keyfile, out)
        self.assertEqual(out.read_bytes(), b"round trip")

    def test_invalid_key_file_refused_and_held_key_intact(self):
        ec.get_aes_key(self.s, self.conn)
        src = self.write("a.txt", b"x")
        for name, content in {"short": base64.b64encode(bytes(31)), "junk": b"@@@", "empty": b"",
                              "urlsafe": base64.urlsafe_b64encode(bytes([251]) * 32)}.items():
            with self.subTest(name), self.assertRaises(ec.ValidationError):
                ec.encrypt_file(self.s, src, self.enc_path("a.txt"), key_file=self.write(name, content))
        with self.assertRaises(ec.FileError):
            ec.encrypt_file(self.s, src, self.enc_path("a.txt"), key_file=self.tmp / "missing")
        self.assertEqual(self.outputs(), [])
        self.assertTrue(self.s.aes_key.present)

    def test_overwrite_of_enc_needs_confirmation_with_existing_key(self):
        keyfile = self.write("existing.key", base64.b64encode(bytes(32)))
        existing = self.enc_path("a.txt")
        existing.write_bytes(b"precious")
        src = self.write("a.txt", b"x")
        with self.assertRaises(ec.FileError):
            ec.encrypt_file(self.s, src, existing, key_file=keyfile)
        self.assertEqual(existing.read_bytes(), b"precious")
        ec.encrypt_file(self.s, src, existing, approved=[existing], key_file=keyfile)
        self.assertNotEqual(existing.read_bytes(), b"precious")

    def test_size_limit_applies_with_existing_key(self):
        keyfile = self.write("existing.key", base64.b64encode(bytes(32)))
        big = self.write("big.bin", b"\0" * (ec.MAX_PLAINTEXT + 1))
        with self.assertRaises(ec.ValidationError) as cm:
            ec.encrypt_file(self.s, big, self.enc_path("big.bin"), key_file=keyfile)
        self.assertIn("big.bin", str(cm.exception))
        self.assertEqual(self.outputs(), [])

    def test_self_test_failure_still_blocks_with_existing_key(self):
        self.s.report.results["aes_gcm"] = (False, "x")
        keyfile = self.write("existing.key", base64.b64encode(bytes(32)))
        with self.assertRaises(ec.SelfTestError):
            ec.encrypt_file(self.s, self.write("a", b"1"), self.enc_path("a"), key_file=keyfile)

    def test_hmac_workflow_has_no_key_file_input(self):
        import inspect
        self.assertNotIn("key_file", inspect.signature(ec.compute_hmac_files).parameters)
        self.assertNotIn("key_file", inspect.signature(ec.get_hmac_key).parameters)


if __name__ == "__main__":
    unittest.main()
