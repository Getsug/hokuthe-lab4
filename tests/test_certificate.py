import unittest

import elgamal_client as ec
from tests.helpers import make_cert, real_ca, test_ca

CA = test_ca()


class CertificateTests(unittest.TestCase):
    def verify(self, raw, user="alice", ca=CA):
        return ec.verify_certificate(raw, user, ca)

    def rejected(self, raw, check, user="alice", ca=CA):
        with self.assertRaises(ec.CertificateRejected) as cm:
            self.verify(raw, user, ca)
        self.assertEqual(cm.exception.failed_check, check)

    def test_valid(self):
        cert = self.verify(make_cert("alice", 12345))
        self.assertEqual((cert.username, cert.pubkey), ("alice", 12345))

    def test_spec_certificate_real_ca(self):
        cert = ec.verify_certificate(ec.TEST_CERT, "mperkin2", real_ca())
        self.assertEqual(cert.pubkey, 1034503561)

    def test_modified_spec_certificate_rejected(self):
        for i in range(5):
            lines = ec.TEST_CERT.split(b"\r\n")
            lines[i] = lines[i][:-1] + (b"7" if lines[i][-1:] != b"7" else b"8")
            with self.assertRaises(ec.CertificateRejected):
                ec.verify_certificate(b"\r\n".join(lines), "mperkin2", real_ca())

    def test_crlf_to_lf_rejected(self):
        self.rejected(make_cert("alice", 5).replace(b"\r\n", b"\n"), "format")

    # --- check 1: format ------------------------------------------------
    def test_format_violations(self):
        good = make_cert("alice", 5)
        lines = good.split(b"\r\n")
        cases = {
            "no final crlf": good[:-2],
            "extra blank line": good + b"\r\n",
            "extra trailing byte": good + b"x",
            "five lines": b"\r\n".join(lines[:5]) + b"\r\n",
            "non ascii": good.replace(b"alice", "alïce".encode("utf-8")),
            "wrong label": good.replace(b"username = ", b"user name = "),
            "short divider": good.replace(b"-" * 40, b"-" * 39),
            "long divider": good.replace(b"-" * 40, b"-" * 41),
            "leading zero p": good.replace(b"= 4294967291", b"= 04294967291"),
            "plus sign key": good.replace(b"user public key = 5", b"user public key = +5"),
            "space in number": good.replace(b"user public key = 5", b"user public key = 5 "),
            "bad username char": make_cert("al.ice", 5),
            "bad base64": good.replace(good.split(b"\r\n")[5][:4], b"!!!!"),
            "short signature": b"\r\n".join(lines[:5] + [b"QUJD"]) + b"\r\n",
            "bare LF inside": good.replace(b"alice\r\n", b"alice\n"),
        }
        for name, raw in cases.items():
            with self.subTest(name):
                self.rejected(raw, "format")

    def test_oversize(self):
        self.rejected(make_cert("alice", 5) + b"A" * 5000, "format")

    # --- check 2: signature ---------------------------------------------
    def test_bad_signature(self):
        self.rejected(make_cert("alice", 5, sign=False), "signature")

    def test_tampered_after_signing(self):
        raw = make_cert("alice", 5).replace(b"user public key = 5", b"user public key = 6")
        self.rejected(raw, "signature")

    def test_wrong_ca(self):
        self.rejected(make_cert("alice", 5), "signature", ca=real_ca())

    # --- check 3: username ----------------------------------------------
    def test_username_mismatch(self):
        self.rejected(make_cert("bob", 5), "username", user="alice")

    def test_username_case_sensitive(self):
        self.rejected(make_cert("Alice", 5), "username", user="alice")

    # --- check 4: parameters --------------------------------------------
    def test_wrong_p(self):
        self.rejected(make_cert("alice", 5, p=4294967279), "parameters")

    def test_wrong_alpha(self):
        self.rejected(make_cert("alice", 5, alpha=2), "parameters")

    def test_ca_file_mismatch(self):
        self.rejected(make_cert("alice", 5), "parameters", ca=test_ca(p=7, alpha=3))

    # --- check 5: key range ---------------------------------------------
    def test_key_range(self):
        self.rejected(make_cert("alice", 0), "public key")
        self.rejected(make_cert("alice", ec.EXPECTED_P), "public key")
        self.rejected(make_cert("alice", ec.EXPECTED_P + 7), "public key")
        self.assertEqual(self.verify(make_cert("alice", 1)).pubkey, 1)
        self.assertEqual(self.verify(make_cert("alice", ec.EXPECTED_P - 1)).pubkey, ec.EXPECTED_P - 1)

    def test_weak_key_flag(self):
        self.assertTrue(ec.beta_is_weak(self.verify(make_cert("alice", 1))))
        self.assertFalse(ec.beta_is_weak(self.verify(make_cert("alice", 2))))

    # --- checks happen in order -------------------------------------------
    def test_order_signature_before_username(self):
        self.rejected(make_cert("bob", 5, sign=False), "signature", user="alice")

    def test_ca_file_errors(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ec.CaInfoError):
                ec.load_ca_info(Path(d) / "missing.txt")
            bad = Path(d) / "bad.txt"
            bad.write_text("p = 1\nalpha = 2\n")
            with self.assertRaises(ec.CaInfoError):
                ec.load_ca_info(bad)


if __name__ == "__main__":
    unittest.main()
