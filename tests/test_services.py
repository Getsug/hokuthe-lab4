import base64
import os
import tempfile
import unittest
from pathlib import Path

import elgamal_client as ec
from tests.fake_server import FakeServer
from tests.helpers import make_cert, make_session

P, ALPHA = ec.EXPECTED_P, ec.EXPECTED_ALPHA
A = 424242
BETA = pow(ALPHA, A, P)
KEY = bytes(range(32))


class ServiceBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.srv = FakeServer(users=("student01", "stranger_ok")).start()
        self.conn = self.srv.conn()
        self.s = make_session(self.tmp)
        self.msgs = []

    def tearDown(self):
        self.srv.stop()
        self._tmp.cleanup()

    def note(self, result):
        self.msgs.append(result.message if hasattr(result, "message") else str(result))
        return result

    def write(self, name, data):
        p = self.tmp / name
        p.write_bytes(data)
        return p

    def assert_no_secret_in_messages(self, *secrets_):
        for m in self.msgs:
            for sec in secrets_:
                self.assertNotIn(sec, m)


class CertificateAndElGamal(ServiceBase):
    def test_fetch_saves_exact_bytes(self):
        raw = make_cert("alice", BETA)
        self.srv.certs["alice"] = raw
        res = ec.fetch_and_verify_certificate(self.s, self.conn, "alice", "recipient")
        self.assertEqual((self.s.recv_dir / "cert_alice.txt").read_bytes(), raw)
        self.assertEqual(self.s.recipient_cert.pubkey, BETA)
        self.assertIsNone(self.s.own_cert)
        self.assertEqual(res.warnings, [])

    def test_no_certificate_saves_nothing(self):
        with self.assertRaises(ec.NoCertificateError):
            ec.fetch_and_verify_certificate(self.s, self.conn, "nobody", "recipient")
        self.assertEqual(os.listdir(self.s.recv_dir), [])
        self.assertIsNone(self.s.recipient_cert)

    def test_rejected_certificate_not_saved_and_does_not_replace_saved(self):
        good = make_cert("alice", BETA)
        saved = self.s.recv_dir / "cert_alice.txt"
        saved.write_bytes(good)
        self.srv.certs["alice"] = make_cert("alice", 99, sign=False)
        with self.assertRaises(ec.CertificateRejected):
            ec.fetch_and_verify_certificate(self.s, self.conn, "alice", "recipient", approved=[saved])
        self.assertEqual(saved.read_bytes(), good)
        self.assertIsNone(self.s.recipient_cert)

    def test_wrong_user_certificate_rejected(self):
        self.srv.certs["alice"] = make_cert("bob", BETA)
        with self.assertRaises(ec.CertificateRejected) as cm:
            ec.fetch_and_verify_certificate(self.s, self.conn, "alice", "recipient")
        self.assertEqual(cm.exception.failed_check, "username")

    def test_existing_saved_cert_needs_approval(self):
        (self.s.recv_dir / "cert_alice.txt").write_bytes(b"old")
        self.srv.certs["alice"] = make_cert("alice", BETA)
        with self.assertRaises(ec.FileError):
            ec.fetch_and_verify_certificate(self.s, self.conn, "alice", "recipient")
        self.assertEqual((self.s.recv_dir / "cert_alice.txt").read_bytes(), b"old")

    def test_dotted_username_blocked_client_side(self):
        with self.assertRaises(ec.ValidationError):
            ec.fetch_and_verify_certificate(self.s, self.conn, "a.b", "own")
        self.assertEqual(self.srv.requests, [])

    def test_weak_key_warning(self):
        self.srv.certs["alice"] = make_cert("alice", 1)
        res = ec.fetch_and_verify_certificate(self.s, self.conn, "alice", "recipient")
        self.assertTrue(any("1" in w for w in res.warnings))

    def test_encrypt_requires_verified_certificate(self):
        with self.assertRaises(ec.ValidationError):
            ec.encrypt_aes_key_for_recipient(self.s, "alice")
        self.srv.certs["alice"] = make_cert("alice", BETA)
        ec.fetch_and_verify_certificate(self.s, self.conn, "alice", "recipient")
        with self.assertRaises(ec.ValidationError):        # recipient field changed since
            ec.encrypt_aes_key_for_recipient(self.s, "bob")
        self.assertEqual(os.listdir(self.s.out_dir), [])

    def full_flow(self, own="student01"):
        self.srv.certs[own] = make_cert(own, BETA)
        ec.fetch_and_verify_certificate(self.s, self.conn, own, "recipient")
        enc = ec.encrypt_aes_key_for_recipient(self.s, own)
        self.note(enc)
        return enc

    def test_encrypt_outputs_and_decrypt_round_trip(self):
        enc = self.full_flow()
        key_file = self.s.out_dir / "student01_original_aes.key"
        out_file = self.s.out_dir / "student01_encrypted_aes_key.txt"
        b64 = key_file.read_bytes()
        self.assertEqual(len(b64), 44)                                  # no trailing newline
        self.assertEqual(len(base64.b64decode(b64, validate=True)), 32)
        raw = out_file.read_bytes()
        self.assertEqual(raw.count(b"\r\n"), 11)
        self.assertEqual(raw.replace(b"\r\n", b"").__len__(), 11 * 12)
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))
        # receive side; self-recipient, so the own certificate reuses the same saved file
        ec.fetch_and_verify_certificate(self.s, self.conn, "student01", "own",
                                        approved=[self.s.cert_path("student01")])
        priv = self.write("private_key.txt", str(A).encode() + b"\n")
        res = self.note(ec.decrypt_elgamal_key(self.s, out_file, priv))
        self.assertEqual(self.s.recovered_key_b64, b64)
        self.assert_no_secret_in_messages(b64.decode(), str(A))
        saved = ec.save_recovered_key(self.s)
        self.assertEqual(saved.paths[0].read_bytes(), b64)
        self.assertEqual(saved.paths[0].name, "aes_b64_student01.key")
        self.assertEqual(saved.paths[0].parent, self.s.out_dir)

    # --- saving the recovered key (D9) ------------------------------------------
    def recover(self, user="student01"):
        """Run the whole El Gamal flow for `user` as both recipient and own certificate."""
        self.srv.certs[user] = make_cert(user, BETA)
        ec.fetch_and_verify_certificate(self.s, self.conn, user, "recipient")
        ec.encrypt_aes_key_for_recipient(self.s, user)
        ec.fetch_and_verify_certificate(self.s, self.conn, user, "own",
                                        approved=[self.s.cert_path(user)])
        priv = self.write("private_key.txt", str(A).encode())
        ec.decrypt_elgamal_key(self.s, self.s.out_dir / f"{user}_encrypted_aes_key.txt", priv)
        return (self.s.out_dir / f"{user}_original_aes.key").read_bytes()

    def test_saved_name_uses_verified_own_certificate_username(self):
        b64 = self.recover("alice")
        res = ec.save_recovered_key(self.s)
        path = self.s.out_dir / "aes_b64_alice.key"
        self.assertEqual(res.paths, [path])
        data = path.read_bytes()
        self.assertEqual(data, b64)
        self.assertEqual(len(data), 44)                          # no trailing newline, nothing else
        self.assertNotIn(b"\n", data)
        self.assertNotIn(b"\r", data)
        self.assertEqual(len(base64.b64decode(data, validate=True)), 32)
        self.assertEqual(base64.b64encode(base64.b64decode(data)), data)
        self.assertEqual(ec.recovered_key_path(self.s), path)

    def test_saved_name_is_fixed_at_decryption_time(self):
        self.recover("alice")
        other = ec.Certificate(P, ALPHA, "mallory", BETA, b"")   # own certificate changes later
        self.s.own_cert = other
        self.assertEqual(ec.save_recovered_key(self.s).paths[0].name, "aes_b64_alice.key")

    def test_save_refused_without_recovered_key(self):
        with self.assertRaises(ec.ValidationError):
            ec.save_recovered_key(self.s)
        with self.assertRaises(ec.ValidationError):
            ec.recovered_key_path(self.s)
        self.assertEqual(os.listdir(self.s.out_dir), [])
        self.s.recovered_key_b64 = b"A" * 43 + b"="                # key but no owner
        with self.assertRaises(ec.ValidationError):
            ec.save_recovered_key(self.s)

    def test_invalid_recovered_data_is_not_written(self):
        self.s.recovered_owner = "alice"
        for bad in (b"short", b"A" * 44, b"A" * 45, base64.b64encode(bytes(31)) + b"A",
                    base64.b64encode(bytes(32)) + b"\n", b"!" * 43 + b"=",
                    base64.urlsafe_b64encode(bytes([251]) * 32)):
            with self.subTest(bad), self.assertRaises(ec.ValidationError):
                self.s.recovered_key_b64 = bad
                ec.save_recovered_key(self.s)
        self.assertEqual(os.listdir(self.s.out_dir), [])

    def test_unsafe_owner_name_never_reaches_a_path(self):
        self.s.recovered_key_b64 = base64.b64encode(bytes(32))
        for bad in ("../evil", "a.b", "a/b", "", "x" * 33):
            self.s.recovered_owner = bad
            with self.subTest(bad), self.assertRaises(ec.ValidationError):
                ec.save_recovered_key(self.s)
        self.assertEqual(os.listdir(self.s.out_dir), [])

    def test_existing_saved_key_needs_confirmation(self):
        b64 = self.recover("alice")
        path = self.s.out_dir / "aes_b64_alice.key"
        path.write_bytes(b"precious")
        with self.assertRaises(ec.FileError):
            ec.save_recovered_key(self.s)
        self.assertEqual(path.read_bytes(), b"precious")
        ec.save_recovered_key(self.s, approved=[path])
        self.assertEqual(path.read_bytes(), b64)
        self.assertEqual(sorted(os.listdir(self.s.out_dir)),
                         sorted(["aes_b64_alice.key", "alice_original_aes.key", "alice_encrypted_aes_key.txt"]))

    def test_failed_decryption_keeps_previous_owner_and_key_together(self):
        self.recover("alice")
        key_before = self.s.recovered_key_b64
        wrong = self.write("wrong.txt", str(A + 1).encode())
        with self.assertRaises(ec.ValidationError):
            ec.decrypt_elgamal_key(self.s, self.s.out_dir / "alice_encrypted_aes_key.txt", wrong)
        self.assertEqual((self.s.recovered_key_b64, self.s.recovered_owner), (key_before, "alice"))

    def test_clear_secrets_clears_owner(self):
        self.recover("alice")
        self.s.clear_secrets()
        self.assertIsNone(self.s.recovered_owner)
        self.assertIsNone(self.s.recovered_key_b64)

    def test_aes_gcm_key_files_unchanged_by_recovered_key_naming(self):
        self.assertEqual(ec.key_path_for(Path("x/report.txt.enc")).name, "report.txt.key")
        self.assertEqual(ec.key_path_for(Path("x/aes_b64_alice.enc")).name, "aes_b64_alice.key")

    def test_decrypt_gating(self):
        self.full_flow()
        cipher = self.s.out_dir / "student01_encrypted_aes_key.txt"
        priv = self.write("private_key.txt", str(A).encode())
        with self.assertRaises(ec.ValidationError):                     # no own certificate yet
            ec.decrypt_elgamal_key(self.s, cipher, priv)
        ec.fetch_and_verify_certificate(self.s, self.conn, "student01", "own",
                                        approved=[self.s.cert_path("student01")])
        wrong = self.write("wrong.txt", str(A + 1).encode())
        with self.assertRaises(ec.ValidationError) as cm:               # a does not match certificate
            ec.decrypt_elgamal_key(self.s, cipher, wrong)
        self.assertNotIn(str(A + 1), str(cm.exception))
        self.assertIsNone(self.s.recovered_key_b64)
        for name, content in (("zero", b"0"), ("big", str(P).encode()), ("neg", b"-5"),
                              ("text", b"abc"), ("two", b"1 2"), ("empty", b"")):
            with self.subTest(name), self.assertRaises(ec.ValidationError):
                ec.decrypt_elgamal_key(self.s, cipher, self.write(name + ".txt", content))

    def test_decrypt_rejects_bad_ciphertext_file(self):
        self.srv.certs["student01"] = make_cert("student01", BETA)
        ec.fetch_and_verify_certificate(self.s, self.conn, "student01", "own")
        priv = self.write("private_key.txt", str(A).encode())
        bad = self.write("bad.txt", b"AAAA\r\n" * 3)
        with self.assertRaises(ec.ValidationError):
            ec.decrypt_elgamal_key(self.s, bad, priv)

    def test_load_saved_certificate_revalidates(self):
        self.assertIsNone(ec.load_saved_certificate(self.s, "student01"))
        self.srv.certs["student01"] = make_cert("student01", BETA)
        ec.fetch_and_verify_certificate(self.s, self.conn, "student01", "own")
        before = len(self.srv.requests)
        cert = ec.load_saved_certificate(self.s, "student01")
        self.assertEqual(cert.pubkey, BETA)
        self.assertEqual(len(self.srv.requests), before)                # no server request
        path = self.s.cert_path("student01")
        path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n"))     # corrupt it
        self.assertIsNone(ec.load_saved_certificate(self.s, "student01"))

    def test_self_test_failure_disables_cert_operations(self):
        self.s.report.results["certificate"] = (False, "broken")
        with self.assertRaises(ec.SelfTestError):
            ec.fetch_and_verify_certificate(self.s, self.conn, "alice", "recipient")
        self.assertEqual(self.srv.requests, [])

    def test_missing_ca_disables(self):
        s = ec.Session(self.tmp / "empty")
        s.start()
        self.assertIsNone(s.ca)
        self.assertFalse(s.report.ok("cert"))
        self.assertTrue(s.report.ok("aes") and s.report.ok("hmac") and s.report.ok("network"))
        with self.assertRaises(ec.SelfTestError):
            ec.fetch_and_verify_certificate(s, self.conn, "alice", "recipient")


class AesWorkflow(ServiceBase):
    def enc_path(self, name="report.txt"):
        return self.s.out_dir / (name + ".enc")

    def test_full_round_trip(self):
        self.srv.next_key = KEY
        self.note(ec.get_aes_key(self.s, self.conn))
        self.assertTrue(self.s.aes_key.present)
        src = self.write("report.txt", b"some data \r\n with CRLF")
        res = self.note(ec.encrypt_file(self.s, src, self.enc_path()))
        self.assertFalse(self.s.aes_key.present)                        # single use
        enc = self.enc_path().read_bytes()
        keyfile = self.s.out_dir / "report.txt.key"
        self.assertEqual(len(enc), len(src.read_bytes()) + 28)
        self.assertEqual(keyfile.read_bytes(), base64.b64encode(KEY))
        out = self.tmp / "restored.txt"
        ec.decrypt_file(self.s, self.conn, self.enc_path(), keyfile, out)
        self.assertEqual(out.read_bytes(), src.read_bytes())
        self.assert_no_secret_in_messages(base64.b64encode(KEY).decode())
        self.assertEqual(sorted(p.name for p in res.paths), ["report.txt.enc", "report.txt.key"])

    def test_key_required_and_cleared(self):
        src = self.write("a.txt", b"x")
        with self.assertRaises(ec.ValidationError):
            ec.encrypt_file(self.s, src, self.enc_path("a.txt"))
        ec.get_aes_key(self.s, self.conn)
        ec.encrypt_file(self.s, src, self.enc_path("a.txt"), approved=[])
        with self.assertRaises(ec.ValidationError):
            ec.encrypt_file(self.s, src, self.enc_path("b.txt"))

    def test_fresh_nonce_per_encryption(self):
        src = self.write("a.txt", b"same")
        nonces = set()
        for i in range(3):
            ec.get_aes_key(self.s, self.conn)
            p = self.s.out_dir / f"a{i}.enc"
            ec.encrypt_file(self.s, src, p)
            nonces.add(p.read_bytes()[:12])
        self.assertEqual(len(nonces), 3)

    def test_failed_write_keeps_key(self):
        ec.get_aes_key(self.s, self.conn)
        src = self.write("a.txt", b"x")
        existing = self.enc_path("a.txt")
        existing.write_bytes(b"precious")
        with self.assertRaises(ec.FileError):                           # overwrite not approved
            ec.encrypt_file(self.s, src, existing)
        self.assertTrue(self.s.aes_key.present)
        self.assertEqual(existing.read_bytes(), b"precious")
        self.assertFalse((self.s.out_dir / "a.txt.key").exists())

    def test_size_limits_and_empty_file(self):
        ec.get_aes_key(self.s, self.conn)
        empty = self.write("empty.bin", b"")
        ec.encrypt_file(self.s, empty, self.enc_path("empty.bin"))
        self.assertEqual(len(self.enc_path("empty.bin").read_bytes()), 28)
        ec.get_aes_key(self.s, self.conn)
        big = self.write("big.bin", b"\0" * (ec.MAX_PLAINTEXT + 1))
        with self.assertRaises(ec.ValidationError) as cm:
            ec.encrypt_file(self.s, big, self.enc_path("big.bin"))
        self.assertIn("big.bin", str(cm.exception))
        self.assertTrue(self.s.aes_key.present)
        edge = self.write("edge.bin", b"\0" * ec.MAX_PLAINTEXT)
        ec.encrypt_file(self.s, edge, self.enc_path("edge.bin"))
        self.assertEqual(len(self.enc_path("edge.bin").read_bytes()), ec.MAX_PAYLOAD)

    def test_decrypt_input_validation_before_network(self):
        before = len(self.srv.requests)
        enc = self.write("t.enc", b"short")
        key = self.write("t.key", base64.b64encode(KEY))
        with self.assertRaises(ec.ValidationError):
            ec.decrypt_file(self.s, self.conn, enc, key, self.tmp / "o")
        enc2 = self.write("t2.enc", b"x" * 100)
        with self.assertRaises(ec.ValidationError):
            ec.decrypt_file(self.s, self.conn, enc2, self.write("bad.key", b"nope"), self.tmp / "o")
        huge = self.write("huge.enc", b"x" * (ec.MAX_PAYLOAD + 1))
        with self.assertRaises(ec.ValidationError):
            ec.decrypt_file(self.s, self.conn, huge, key, self.tmp / "o")
        self.assertEqual(len(self.srv.requests), before)

    def test_decrypt_with_wrong_key_is_server_error(self):
        blob = ec.aes_gcm_encrypt(KEY, b"data")
        enc = self.write("w.enc", blob)
        key = self.write("w.key", base64.b64encode(bytes(32)))
        with self.assertRaises(ec.ServerError):
            ec.decrypt_file(self.s, self.conn, enc, key, self.tmp / "o")
        self.assertFalse((self.tmp / "o").exists())

    def test_self_test_failure_blocks_aes(self):
        self.s.report.results["aes_gcm"] = (False, "x")
        before = len(self.srv.requests)
        enc = self.write("t.enc", b"x" * 40)
        with self.assertRaises(ec.SelfTestError):
            ec.decrypt_file(self.s, self.conn, enc, self.write("t.key", base64.b64encode(KEY)), self.tmp / "o")
        self.assertEqual(len(self.srv.requests), before)
        self.s.aes_key.set(KEY)
        with self.assertRaises(ec.SelfTestError):
            ec.encrypt_file(self.s, self.write("a", b"1"), self.enc_path("a"))


class HmacWorkflow(ServiceBase):
    def paths(self, name="f.txt"):
        return self.s.out_dir / (name + ".hmac"), self.s.out_dir / (name + ".hmackey")

    def compute(self, data=b"hello world", name="f.txt"):
        src = self.write(name, data)
        hm, hk = self.paths(name)
        ec.get_hmac_key(self.s, self.conn)
        ec.compute_hmac_files(self.s, src, hm, hk)
        return src, hm, hk

    def test_compute_then_verify(self):
        self.srv.next_key = KEY
        ec.get_hmac_key(self.s, self.conn)
        src = self.write("f.txt", b"hello world")
        hm, hk = self.paths()
        res = self.note(ec.compute_hmac_files(self.s, src, hm, hk))
        self.assertEqual(hm.read_bytes(), b"WFxl5t64uHbtdCIsWWQGDnBxkt+M6bkbYZjeFz+//y4=")
        self.assertEqual(hk.read_bytes(), base64.b64encode(KEY))
        self.assertFalse(self.s.hmac_key.present)
        out = ec.verify_hmac_files(self.s, self.conn, src, hm, hk)
        self.assertIs(out.outcome, ec.HmacOutcome.VERIFIED)
        self.assert_no_secret_in_messages(base64.b64encode(KEY).decode())

    def test_changed_file_is_failed_not_error(self):
        src, hm, hk = self.compute()
        src.write_bytes(b"hello worle")
        out = ec.verify_hmac_files(self.s, self.conn, src, hm, hk)
        self.assertIs(out.outcome, ec.HmacOutcome.FAILED)
        self.assertIn("not an error", out.message)
        self.assertIn("local recomputation", out.message)

    def test_empty_file(self):
        src, hm, hk = self.compute(b"", "e.txt")
        self.assertIs(ec.verify_hmac_files(self.s, self.conn, src, hm, hk).outcome, ec.HmacOutcome.VERIFIED)

    def test_error_cases_map_to_error(self):
        src, hm, hk = self.compute()
        before = len(self.srv.requests)
        junk = self.write("junk.hmac", b"!!!")
        short = self.write("short.hmackey", base64.b64encode(bytes(16)))
        for hmac_p, key_p in ((junk, hk), (hm, short), (self.tmp / "missing", hk)):
            out = ec.verify_hmac_files(self.s, self.conn, src, hmac_p, key_p)
            self.assertIs(out.outcome, ec.HmacOutcome.ERROR)
        big = self.write("big", b"0" * (ec.MAX_PAYLOAD + 1))
        self.assertIs(ec.verify_hmac_files(self.s, self.conn, big, hm, hk).outcome, ec.HmacOutcome.ERROR)
        self.assertEqual(len(self.srv.requests), before)                # all caught client-side
        stranger = ec.Conn("127.0.0.1", self.srv.port, "stranger")
        self.assertIs(ec.verify_hmac_files(self.s, stranger, src, hm, hk).outcome, ec.HmacOutcome.ERROR)
        dead = ec.Conn("127.0.0.1", 1, "student01")
        self.assertIs(ec.verify_hmac_files(self.s, dead, src, hm, hk).outcome, ec.HmacOutcome.ERROR)
        self.srv.override = lambda h, p: None
        self.assertIs(ec.verify_hmac_files(self.s, self.conn, src, hm, hk).outcome, ec.HmacOutcome.ERROR)

    def test_self_test_failure_blocks_verify(self):
        src, hm, hk = self.compute()
        self.s.report.results["hmac"] = (False, "x")
        before = len(self.srv.requests)
        out = ec.verify_hmac_files(self.s, self.conn, src, hm, hk)
        self.assertIs(out.outcome, ec.HmacOutcome.ERROR)
        self.assertEqual(len(self.srv.requests), before)

    def test_keys_are_not_shared_between_workflows(self):
        ec.get_aes_key(self.s, self.conn)
        src = self.write("f.txt", b"x")
        with self.assertRaises(ec.ValidationError):
            ec.compute_hmac_files(self.s, src, *self.paths())
        self.assertTrue(self.s.aes_key.present)
        self.assertFalse(self.s.hmac_key.present)

    def test_failed_write_keeps_key(self):
        ec.get_hmac_key(self.s, self.conn)
        src = self.write("f.txt", b"x")
        hm, hk = self.paths()
        hm.write_bytes(b"precious")
        with self.assertRaises(ec.FileError):
            ec.compute_hmac_files(self.s, src, hm, hk)
        self.assertTrue(self.s.hmac_key.present)
        self.assertEqual(hm.read_bytes(), b"precious")
        self.assertFalse(hk.exists())

    def test_clear_secrets(self):
        ec.get_hmac_key(self.s, self.conn)
        ec.get_aes_key(self.s, self.conn)
        self.s.recovered_key_b64 = b"x" * 44
        self.s.clear_secrets()
        self.assertFalse(self.s.hmac_key.present or self.s.aes_key.present)
        self.assertIsNone(self.s.recovered_key_b64)


class SessionStart(unittest.TestCase):
    def test_start_creates_folders_and_runs_self_tests_with_real_ca(self):
        from tests.helpers import BASE
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ec.CA_FILENAME).write_bytes((BASE / ec.CA_FILENAME).read_bytes())
            s = ec.Session(Path(d))
            s.start()
            self.assertTrue((Path(d) / "Results" / "outputs").is_dir())
            self.assertTrue((Path(d) / "Results" / "received").is_dir())
            for cap in ("network", "aes", "hmac", "cert"):
                self.assertTrue(s.report.ok(cap), cap)


if __name__ == "__main__":
    unittest.main()
