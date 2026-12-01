import base64
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import elgamal_client as ec
from tests.fake_server import FakeServer
from tests.helpers import make_cert, make_session, real_ca

P, ALPHA = ec.EXPECTED_P, ec.EXPECTED_ALPHA
A = 31337
BETA = pow(ALPHA, A, P)


def ok_report():
    return ec.run_self_tests(real_ca())


def state(**kw):
    base = dict(report=ok_report(),
                fields={"host": "h", "port": "8080", "username": "me", "recipient": "bob"})
    base.update(kw)
    return ec.UiState(**base)


class EnabledLogic(unittest.TestCase):
    def test_idle_baseline(self):
        e = ec.compute_enabled(state())
        self.assertTrue(e["cert_fetch"] and e["own_fetch"] and e["aes_getkey"] and e["hmac_getkey"])
        self.assertFalse(e["cert_encrypt"] or e["elg_decrypt"] or e["aes_encrypt"]
                         or e["hmac_compute"] or e["aes_decrypt"] or e["hmac_verify"])

    def test_busy_disables_everything_conflicting(self):
        st = state(busy=True, recipient_cert_user="bob", aes_key_present=True, hmac_key_present=True,
                   recovered_present=True,
                   fields={"host": "h", "port": "1", "username": "me", "recipient": "bob",
                           "aes_in": "a", "aes_out": "b", "hmac_in": "a", "hmac_out": "b", "hmac_outkey": "c"})
        e = ec.compute_enabled(st)
        for name, value in e.items():
            if name not in ("elg_reveal", "elg_hide"):
                self.assertFalse(value, name)
        self.assertTrue(e["elg_reveal"] and e["elg_hide"])

    def test_missing_connection_fields(self):
        for missing in ("host", "port", "username"):
            fields = {"host": "h", "port": "8080", "username": "me", "recipient": "bob"}
            fields[missing] = " "
            e = ec.compute_enabled(state(fields=fields))
            self.assertFalse(e["aes_getkey"] or e["cert_fetch"], missing)

    def test_encrypt_needs_verified_matching_recipient(self):
        self.assertFalse(ec.compute_enabled(state())["cert_encrypt"])
        self.assertTrue(ec.compute_enabled(state(recipient_cert_user="bob"))["cert_encrypt"])
        self.assertFalse(ec.compute_enabled(state(recipient_cert_user="alice"))["cert_encrypt"])

    def test_decrypt_needs_own_cert_and_inputs(self):
        f = {"host": "h", "port": "1", "username": "me", "recipient": "", "elg_cipher": "c", "elg_priv": "p"}
        self.assertTrue(ec.compute_enabled(state(own_cert_user="me", fields=f))["elg_decrypt"])
        self.assertFalse(ec.compute_enabled(state(own_cert_user=None, fields=f))["elg_decrypt"])
        self.assertFalse(ec.compute_enabled(state(own_cert_user="someone", fields=f))["elg_decrypt"])
        self.assertFalse(ec.compute_enabled(state(own_cert_user="me", fields=dict(f, elg_priv="")))["elg_decrypt"])

    def test_key_gating_is_per_workflow(self):
        f = dict(host="h", port="1", username="me", aes_in="a", aes_out="b",
                 hmac_in="a", hmac_out="b", hmac_outkey="c")
        e = ec.compute_enabled(state(aes_key_present=True, fields=f))
        self.assertTrue(e["aes_encrypt"])
        self.assertFalse(e["hmac_compute"])
        e = ec.compute_enabled(state(hmac_key_present=True, fields=f))
        self.assertTrue(e["hmac_compute"])
        self.assertFalse(e["aes_encrypt"])

    def test_self_test_failures_disable_affected_controls_only(self):
        rep = ok_report()
        rep.results["hmac"] = (False, "bad hmac")
        f = {"host": "h", "port": "1", "username": "me", "hmac_v_in": "a", "hmac_v_mac": "b", "hmac_v_key": "c",
             "aes_dec_enc": "a", "aes_dec_key": "b", "aes_dec_out": "c"}
        e = ec.compute_enabled(state(report=rep, hmac_key_present=True, fields=f))
        self.assertFalse(e["hmac_verify"] or e["hmac_compute"])
        self.assertTrue(e["aes_decrypt"])
        rep.results["framing"] = (False, "bad framing")
        e = ec.compute_enabled(state(report=rep, fields=f))
        self.assertFalse(e["aes_getkey"] or e["aes_decrypt"] or e["hmac_getkey"] or e["cert_fetch"])
        self.assertIn("bad framing", ec.compute_hints(state(report=rep))["self_test"])

    def test_aes_key_source_selector(self):
        f = dict(host="h", port="1", username="me", aes_in="a", aes_out="b")
        # server source (default): Get New AES Key available, encrypt needs a held key
        e = ec.compute_enabled(state(fields=f))
        self.assertTrue(e["aes_getkey"])
        self.assertFalse(e["aes_encrypt"])
        self.assertTrue(ec.compute_enabled(state(aes_key_present=True, fields=f))["aes_encrypt"])
        # file source: Get New AES Key is disabled, encrypt needs a key file but no held key
        f["aes_source"] = "file"
        e = ec.compute_enabled(state(fields=f))
        self.assertFalse(e["aes_getkey"])
        self.assertFalse(e["aes_encrypt"])
        e = ec.compute_enabled(state(fields=dict(f, aes_keyfile="k.key")))
        self.assertTrue(e["aes_encrypt"])
        self.assertFalse(ec.compute_enabled(state(busy=True, fields=dict(f, aes_keyfile="k.key")))["aes_encrypt"])
        # a held server key does not satisfy the file source
        self.assertFalse(ec.compute_enabled(state(aes_key_present=True, fields=f))["aes_encrypt"])
        self.assertIn("key file", ec.compute_hints(state(fields=f))["aes"])
        self.assertEqual(ec.compute_hints(state(fields=dict(f, aes_keyfile="k")))["aes"], "")

    def test_elgamal_key_source_selector(self):
        f = {"host": "h", "port": "1", "username": "me", "recipient": "bob"}
        self.assertTrue(ec.compute_enabled(state(recipient_cert_user="bob", fields=f))["cert_encrypt"])
        f["elg_source"] = "file"
        self.assertFalse(ec.compute_enabled(state(recipient_cert_user="bob", fields=f))["cert_encrypt"])
        self.assertIn("AES key file", ec.compute_hints(state(recipient_cert_user="bob", fields=f))["cert"])
        f["elg_keyfile"] = "k.key"
        self.assertTrue(ec.compute_enabled(state(recipient_cert_user="bob", fields=f))["cert_encrypt"])
        self.assertFalse(ec.compute_enabled(state(recipient_cert_user=None, fields=f))["cert_encrypt"])

    def test_hmac_controls_ignore_key_sources(self):
        f = dict(host="h", port="1", username="me", aes_source="file", elg_source="file",
                 hmac_in="a", hmac_out="b", hmac_outkey="c")
        e = ec.compute_enabled(state(hmac_key_present=True, fields=f))
        self.assertTrue(e["hmac_getkey"] and e["hmac_compute"])

    def test_hints_explain_missing_prerequisites(self):
        h = ec.compute_hints(state())
        self.assertIn("recipient's certificate", h["cert"])
        self.assertIn("own certificate", h["own"])
        self.assertIn("AES key", h["aes"])
        self.assertIn("HMAC key", h["hmac"])
        h = ec.compute_hints(state(recipient_cert_user="bob", own_cert_user="me", aes_key_present=True,
                                   hmac_key_present=True))
        self.assertEqual((h["cert"], h["own"], h["aes"], h["hmac"]), ("", "", "", ""))


class GuiSmoke(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.srv = FakeServer().start()
        self.session = make_session(self.tmp)
        try:
            self.root = ec.tk.Tk()
        except ec.tk.TclError:
            self.srv.stop()
            self._tmp.cleanup()
            self.skipTest("no display available")
        self.root.withdraw()
        self.patches = [mock.patch.object(ec.messagebox, name, return_value=val)
                        for name, val in (("askyesno", True), ("showwarning", None), ("showerror", None),
                                          ("askokcancel", True))]
        self.mb = {p.attribute: p.start() for p in self.patches}
        self.app = ec.App(self.root, self.session)
        self.app.v["host"].set("127.0.0.1")
        self.app.v["port"].set(str(self.srv.port))
        self.app.v["username"].set("student01")

    def tearDown(self):
        for p in self.patches:
            p.stop()
        try:
            self.app.shutdown()
            self.root.destroy()
        except Exception:
            pass
        self.srv.stop()
        self._tmp.cleanup()

    def pump(self, cond=None, timeout=10.0):
        end = time.time() + timeout
        while time.time() < end:
            self.root.update()
            if (cond() if cond else not self.app.busy):
                self.root.update()
                return
            time.sleep(0.01)
        self.fail("timed out waiting for the GUI")

    def enabled(self, name):
        return "disabled" not in self.app.buttons[name].state()

    def log(self):
        return self.app.status.get("1.0", "end")

    def test_initial_state(self):
        self.pump(lambda: True)
        self.assertTrue(self.enabled("aes_getkey"))
        for name in ("aes_encrypt", "hmac_compute", "cert_encrypt", "elg_decrypt", "hmac_verify"):
            self.assertFalse(self.enabled(name), name)

    def test_hmac_workflow_verified_and_failed(self):
        src = self.tmp / "data.txt"
        src.write_bytes(b"hello world")
        self.app.do_get_hmac_key()
        self.pump()
        self.assertTrue(self.session.hmac_key.present)
        self.assertTrue(self.enabled("hmac_getkey") and not self.enabled("hmac_compute"))
        self.app._set("hmac_in", str(src))
        self.app._set("hmac_out", str(self.session.out_dir / "data.txt.hmac"))
        self.app._set("hmac_outkey", str(self.session.out_dir / "data.txt.hmackey"))
        self.pump(lambda: self.enabled("hmac_compute"))
        self.app.do_compute_hmac()
        self.pump()
        self.assertFalse(self.session.hmac_key.present)
        for k, p in (("hmac_v_in", src), ("hmac_v_mac", self.session.out_dir / "data.txt.hmac"),
                     ("hmac_v_key", self.session.out_dir / "data.txt.hmackey")):
            self.app._set(k, str(p))
        self.pump(lambda: self.enabled("hmac_verify"))
        self.app.do_verify_hmac()
        self.pump()
        self.assertIn("VERIFIED", self.app.hmac_result.get())
        src.write_bytes(b"hello worle")
        self.app.do_verify_hmac()
        self.pump()
        self.assertIn("FAILED", self.app.hmac_result.get())
        self.assertNotIn("ERROR", self.app.hmac_result.get())
        self.mb["showerror"].assert_not_called()                 # FAILED is never an error dialog
        key_b64 = (self.session.out_dir / "data.txt.hmackey").read_text()
        self.assertNotIn(key_b64, self.log())                    # the key never reaches the status area

    def test_buttons_disabled_while_busy(self):
        self.srv.delay = 0.4
        self.app.do_get_aes_key()
        self.root.update()
        self.assertTrue(self.app.busy)
        for name in ("aes_getkey", "hmac_getkey", "cert_fetch", "own_fetch"):
            self.assertFalse(self.enabled(name), name)
        self.assertIn("disabled", self.app.inputs[0].state())
        self.pump()
        self.assertTrue(self.enabled("aes_getkey"))
        self.assertTrue(self.session.aes_key.present)

    def test_second_action_ignored_while_busy(self):
        self.srv.delay = 0.3
        self.app.do_get_aes_key()
        self.app.do_get_hmac_key()                              # ignored: one operation at a time
        self.pump()
        self.assertTrue(self.session.aes_key.present)
        self.assertFalse(self.session.hmac_key.present)

    def test_aes_workflow_round_trip(self):
        src = self.tmp / "report.txt"
        src.write_bytes(b"secret\r\nbytes")
        self.app.do_get_aes_key()
        self.pump()
        self.app._set("aes_in", str(src))
        self.app._set("aes_out", str(self.session.out_dir / "report.txt.enc"))
        self.pump(lambda: self.enabled("aes_encrypt"))
        self.app.do_encrypt_file()
        self.pump()
        self.assertFalse(self.session.aes_key.present)
        self.assertFalse(self.enabled("aes_encrypt"))
        self.app._set("aes_dec_enc", str(self.session.out_dir / "report.txt.enc"))
        self.app._set("aes_dec_key", str(self.session.out_dir / "report.txt.key"))
        self.app._set("aes_dec_out", str(self.tmp / "back.txt"))
        self.pump(lambda: self.enabled("aes_decrypt"))
        self.app.do_decrypt_file()
        self.pump()
        self.assertEqual((self.tmp / "back.txt").read_bytes(), b"secret\r\nbytes")

    def test_overwrite_declined_writes_nothing(self):
        src = self.tmp / "report.txt"
        src.write_bytes(b"x")
        existing = self.session.out_dir / "report.txt.enc"
        existing.write_bytes(b"precious")
        self.app.do_get_aes_key()
        self.pump()
        self.app._set("aes_in", str(src))
        self.app._set("aes_out", str(existing))
        self.mb["askyesno"].return_value = False
        self.pump(lambda: self.enabled("aes_encrypt"))
        self.app.do_encrypt_file()
        self.root.update()
        self.assertFalse(self.app.busy)
        self.assertEqual(existing.read_bytes(), b"precious")
        self.assertTrue(self.session.aes_key.present)           # key not consumed
        self.assertIn("cancelled", self.log())
        self.mb["askyesno"].return_value = True
        self.app.do_encrypt_file()
        self.pump()
        self.assertNotEqual(existing.read_bytes(), b"precious")

    def test_client_side_validation_does_not_contact_server(self):
        self.app.v["username"].set("bad name")
        self.pump(lambda: True)
        self.app.do_get_aes_key()
        self.root.update()
        self.assertFalse(self.app.busy)
        self.assertEqual(self.srv.requests, [])
        self.assertIn("Username must be", self.log())

    def test_dotted_username_cannot_fetch_own_certificate(self):
        self.srv.users.add("first.last")
        self.app.v["username"].set("first.last")
        self.app.do_fetch_own()
        self.root.update()
        self.assertEqual(self.srv.requests, [])
        self.assertIn("dots are not allowed", self.log())

    def test_certificate_and_elgamal_flow(self):
        self.srv.certs["student01"] = make_cert("student01", BETA)
        self.app.v["recipient"].set("student01")
        self.pump(lambda: self.enabled("cert_fetch"))
        self.assertFalse(self.enabled("cert_encrypt"))
        self.app.do_fetch_recipient()
        self.pump()
        self.assertIn("Valid certificate", self.app.cert_status.get())
        self.assertTrue(self.enabled("cert_encrypt"))
        self.app.do_encrypt_key()
        self.pump()
        cipher = self.session.out_dir / "student01_encrypted_aes_key.txt"
        self.assertTrue(cipher.is_file())
        # own certificate: the saved copy is revalidated, so no new request is needed
        requests_before = len(self.srv.requests)
        self.app.do_fetch_own()
        self.root.update()
        self.assertEqual(len(self.srv.requests), requests_before)
        self.assertIn("revalidated", self.app.own_status.get())
        priv = self.tmp / "private_key.txt"
        priv.write_text(str(A))
        self.app._set("elg_cipher", str(cipher))
        self.app._set("elg_priv", str(priv))
        self.pump(lambda: self.enabled("elg_decrypt"))
        self.app.do_decrypt_key()
        self.pump()
        self.assertEqual(self.app.key_display.get(), ec.MASK)           # masked by default
        key = (self.session.out_dir / "student01_original_aes.key").read_text()
        self.app.reveal()
        self.assertEqual(self.app.key_display.get(), key)
        self.assertIsNotNone(self.app.reveal_timer)
        self.app.hide()
        self.assertEqual(self.app.key_display.get(), ec.MASK)
        self.assertIsNone(self.app.reveal_timer)
        self.assertNotIn(key, self.log())                               # never in the status area
        self.assertNotIn(str(A), self.log())

    def recover_in_gui(self):
        self.srv.certs["student01"] = make_cert("student01", BETA)
        self.app.v["recipient"].set("student01")
        self.app.do_fetch_recipient()
        self.pump()
        self.app.do_encrypt_key()
        self.pump()
        self.app.do_fetch_own()                     # saved copy is revalidated, no request
        self.root.update()
        priv = self.tmp / "private_key.txt"
        priv.write_text(str(A))
        self.app._set("elg_cipher", str(self.session.out_dir / "student01_encrypted_aes_key.txt"))
        self.app._set("elg_priv", str(priv))
        self.pump(lambda: self.enabled("elg_decrypt"))
        self.app.do_decrypt_key()
        self.pump()
        return (self.session.out_dir / "student01_original_aes.key").read_bytes()

    def test_aes_existing_key_flow_in_gui(self):
        key = bytes(range(32))
        keyfile = self.tmp / "my.key"
        keyfile.write_bytes(base64.b64encode(key))
        src = self.tmp / "report.txt"
        src.write_bytes(b"gui existing key")
        self.app.do_get_aes_key()                                    # a server key is being held
        self.pump()
        self.app.v["aes_source"].set("file")
        self.app._set("aes_in", str(src))
        self.app._set("aes_out", str(self.session.out_dir / "report.txt.enc"))
        self.pump(lambda: True)
        self.assertFalse(self.enabled("aes_getkey"))                 # disabled in file mode
        self.assertFalse(self.enabled("aes_encrypt"))                # no key file chosen yet
        self.app._set("aes_keyfile", str(keyfile))
        self.pump(lambda: self.enabled("aes_encrypt"))
        self.app.do_encrypt_file()
        self.pump()
        self.assertEqual(sorted(p.name for p in self.session.out_dir.iterdir()), ["report.txt.enc"])
        self.assertTrue(self.session.aes_key.present)                # held server key untouched
        blob = (self.session.out_dir / "report.txt.enc").read_bytes()
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.assertEqual(AESGCM(key).decrypt(blob[:12], blob[12:], None), b"gui existing key")
        self.assertIn("No new key file was written", self.log())

    def test_aes_server_key_flow_still_writes_key_and_enc(self):
        src = self.tmp / "report.txt"
        src.write_bytes(b"x")
        self.app.do_get_aes_key()
        self.pump()
        self.app._set("aes_in", str(src))
        self.app._set("aes_out", str(self.session.out_dir / "report.txt.enc"))
        self.pump(lambda: self.enabled("aes_encrypt"))
        self.app.do_encrypt_file()
        self.pump()
        self.assertEqual(sorted(p.name for p in self.session.out_dir.iterdir()),
                         ["report.txt.enc", "report.txt.key"])

    def test_aes_overwrite_prompt_lists_only_enc_for_existing_key(self):
        keyfile = self.tmp / "my.key"
        keyfile.write_bytes(base64.b64encode(bytes(32)))
        src = self.tmp / "a.txt"
        src.write_bytes(b"x")
        enc = self.session.out_dir / "a.txt.enc"
        enc.write_bytes(b"precious")
        (self.session.out_dir / "a.txt.key").write_bytes(b"other key file")
        self.app.v["aes_source"].set("file")
        for k, v in (("aes_in", src), ("aes_out", enc), ("aes_keyfile", keyfile)):
            self.app._set(k, str(v))
        self.pump(lambda: self.enabled("aes_encrypt"))
        self.mb["askyesno"].reset_mock()
        self.mb["askyesno"].return_value = False
        self.app.do_encrypt_file()
        self.root.update()
        prompt = str(self.mb["askyesno"].call_args)
        self.assertIn("a.txt.enc", prompt)
        self.assertNotIn("a.txt.key", prompt)                        # the unrelated .key is not touched
        self.assertEqual(enc.read_bytes(), b"precious")

    def test_elgamal_existing_key_flow_in_gui(self):
        key = secrets.token_bytes(32)
        keyfile = self.tmp / "my.key"
        keyfile.write_bytes(base64.b64encode(key))
        self.srv.certs["student01"] = make_cert("student01", BETA)
        self.app.v["recipient"].set("student01")
        self.app.do_fetch_recipient()
        self.pump()
        self.app.v["elg_source"].set("file")
        self.pump(lambda: True)
        self.assertFalse(self.enabled("cert_encrypt"))               # key file still missing
        self.app._set("elg_keyfile", str(keyfile))
        self.pump(lambda: self.enabled("cert_encrypt"))
        self.app.do_encrypt_key()
        self.pump()
        out = self.session.out_dir
        self.assertEqual(sorted(p.name for p in out.iterdir()),
                         ["student01_encrypted_aes_key.txt", "student01_original_aes.key"])
        self.assertEqual((out / "student01_original_aes.key").read_bytes(), base64.b64encode(key))
        self.assertIn("existing key", self.log())
        self.assertNotIn(base64.b64encode(key).decode(), self.log())

    def test_elgamal_overwrite_prompt_names_new_files(self):
        self.srv.certs["student01"] = make_cert("student01", BETA)
        self.app.v["recipient"].set("student01")
        self.app.do_fetch_recipient()
        self.pump()
        (self.session.out_dir / "student01_original_aes.key").write_bytes(b"precious")
        self.mb["askyesno"].reset_mock()
        self.mb["askyesno"].return_value = False
        self.app.do_encrypt_key()
        self.root.update()
        self.assertIn("student01_original_aes.key", str(self.mb["askyesno"].call_args))
        self.assertEqual((self.session.out_dir / "student01_original_aes.key").read_bytes(), b"precious")
        self.assertFalse((self.session.out_dir / "student01_encrypted_aes_key.txt").exists())

    def test_save_recovered_key_in_gui(self):
        b64 = self.recover_in_gui()
        self.assertTrue(self.enabled("elg_save"))
        self.app.do_save_recovered()
        self.pump()
        saved = self.session.out_dir / "aes_b64_student01.key"
        self.assertEqual(saved.read_bytes(), b64)
        self.assertEqual(len(saved.read_bytes()), 44)
        self.assertFalse((self.session.out_dir / "aes_key_recovered_b64.txt").exists())
        self.assertIn("aes_b64_student01.key", self.log())
        self.assertNotIn(b64.decode(), self.log())
        # Reveal / Hide behave as before
        self.assertEqual(self.app.key_display.get(), ec.MASK)
        self.app.reveal()
        self.assertEqual(self.app.key_display.get(), b64.decode())
        self.app.hide()
        self.assertEqual(self.app.key_display.get(), ec.MASK)

    def test_save_recovered_key_overwrite_confirmation(self):
        b64 = self.recover_in_gui()
        saved = self.session.out_dir / "aes_b64_student01.key"
        saved.write_bytes(b"precious")
        self.mb["askyesno"].reset_mock()
        self.mb["askyesno"].return_value = False
        self.app.do_save_recovered()
        self.root.update()
        self.mb["askyesno"].assert_called_once()
        self.assertIn("aes_b64_student01.key", str(self.mb["askyesno"].call_args))
        self.assertEqual(saved.read_bytes(), b"precious")
        self.mb["askyesno"].return_value = True
        self.app.do_save_recovered()
        self.pump()
        self.assertEqual(saved.read_bytes(), b64)

    def test_save_button_disabled_without_recovered_key(self):
        self.pump(lambda: True)
        self.assertFalse(self.enabled("elg_save"))
        self.app.do_save_recovered()                 # direct call: reported, nothing written
        self.root.update()
        self.assertIn("no recovered key", self.log())
        self.assertFalse(self.app.busy)
        self.assertEqual(list(self.session.out_dir.iterdir()), [])

    def test_rejected_certificate_is_not_an_error_dialog(self):
        self.srv.certs["bob"] = make_cert("bob", 5, sign=False)
        self.app.v["recipient"].set("bob")
        self.app.do_fetch_recipient()
        self.pump()
        self.assertIn("REJECTED", self.log())
        self.assertFalse(self.enabled("cert_encrypt"))
        self.mb["showerror"].assert_not_called()
        self.assertEqual(list(self.session.recv_dir.iterdir()), [])

    def test_no_certificate_message(self):
        self.app.v["recipient"].set("nobody")
        self.app.do_fetch_recipient()
        self.pump()
        self.assertIn("no certificate for that user", self.log())
        self.assertIn("No certificate for that user", self.app.cert_status.get())

    def test_weak_key_shows_warning(self):
        self.srv.certs["weak"] = make_cert("weak", 1)
        self.app.v["recipient"].set("weak")
        self.app.do_fetch_recipient()
        self.pump()
        self.mb["showwarning"].assert_called_once()
        self.assertIn("Security warning", self.log())

    def test_close_clears_secrets_and_stops(self):
        self.app.do_get_aes_key()
        self.pump()
        self.session.recovered_key_b64 = b"x" * 44
        self.app.on_close()
        self.assertTrue(self.app.closing)
        self.assertFalse(self.session.aes_key.present)
        self.assertIsNone(self.session.recovered_key_b64)

    def test_close_while_busy_asks_and_can_cancel(self):
        self.srv.delay = 0.3
        self.app.do_get_aes_key()
        self.root.update()
        self.mb["askokcancel"].return_value = False
        self.app.on_close()
        self.assertFalse(self.app.closing)
        self.mb["askokcancel"].return_value = True
        self.app.on_close()
        self.assertTrue(self.app.closing)


if __name__ == "__main__":
    unittest.main()
