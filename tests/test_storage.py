import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import elgamal_client as ec


def inject(attr, fail_on):
    """Patch ec.<attr> so the calls whose 1-based numbers are in fail_on raise OSError."""
    real = getattr(ec, attr)
    state = {"n": 0}

    def wrapper(*a, **k):
        state["n"] += 1
        if state["n"] in fail_on:
            raise OSError(5, "injected failure")
        return real(*a, **k)
    return mock.patch.object(ec, attr, wrapper)


class StorageBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def names(self):
        return sorted(os.listdir(self.dir))

    def put(self, name, data):
        (self.dir / name).write_bytes(data)
        return self.dir / name


class SingleWrite(StorageBase):
    def test_new_file_exact_bytes_crlf(self):
        data = b"line1\r\nline2\r\n\x00\xff"
        ec.write_file(self.dir / "a.txt", data)
        self.assertEqual((self.dir / "a.txt").read_bytes(), data)
        self.assertEqual(self.names(), ["a.txt"])

    def test_creates_parent_folders(self):
        ec.write_file(self.dir / "x" / "y" / "a.txt", b"1")
        self.assertEqual((self.dir / "x" / "y" / "a.txt").read_bytes(), b"1")

    def test_overwrite_requires_approval(self):
        p = self.put("a.txt", b"old")
        with self.assertRaises(ec.FileError):
            ec.write_file(p, b"new")
        self.assertEqual(p.read_bytes(), b"old")
        ec.write_file(p, b"new", approved_overwrite=[p])
        self.assertEqual(p.read_bytes(), b"new")
        self.assertEqual(self.names(), ["a.txt"])

    def test_failure_at_each_step_keeps_original(self):
        for attr, n in (("_fsync", 1), ("_replace", 1)):
            with self.subTest(attr):
                p = self.put("a.txt", b"old")
                with inject(attr, {n}), self.assertRaises(ec.FileError):
                    ec.write_file(p, b"new", approved_overwrite=[p])
                self.assertEqual(p.read_bytes(), b"old")
                self.assertEqual(self.names(), ["a.txt"])

    def test_failure_on_new_file_leaves_nothing(self):
        with inject("_replace", {1}), self.assertRaises(ec.FileError):
            ec.write_file(self.dir / "a.txt", b"new")
        self.assertEqual(self.names(), [])

    def test_refuses_directory(self):
        (self.dir / "d").mkdir()
        with self.assertRaises(ec.FileError):
            ec.write_file(self.dir / "d", b"x", approved_overwrite=[self.dir / "d"])

    def test_transient_permission_error_retried(self):
        real = ec._replace
        calls = {"n": 0}

        def flaky(a, b):
            calls["n"] += 1
            if calls["n"] < 3:
                raise PermissionError(13, "locked")
            return real(a, b)
        with mock.patch.object(ec, "_replace", flaky):
            ec.write_file(self.dir / "a.txt", b"ok")
        self.assertEqual((self.dir / "a.txt").read_bytes(), b"ok")


class GroupWrite(StorageBase):
    def items(self):
        return [(self.dir / "r.key", b"NEWKEY"), (self.dir / "r.enc", b"NEWENC")]

    def test_success_new_files(self):
        self.assertEqual(ec.write_files_transactional(self.items()), [])
        self.assertEqual(self.names(), ["r.enc", "r.key"])
        self.assertEqual((self.dir / "r.key").read_bytes(), b"NEWKEY")

    def test_success_over_existing_leaves_no_tmp_or_bak(self):
        k, e = self.put("r.key", b"OLDKEY"), self.put("r.enc", b"OLDENC")
        ec.write_files_transactional(self.items(), approved_overwrite=[k, e])
        self.assertEqual((k.read_bytes(), e.read_bytes()), (b"NEWKEY", b"NEWENC"))
        self.assertEqual(self.names(), ["r.enc", "r.key"])

    def assert_originals(self):
        self.assertEqual((self.dir / "r.key").read_bytes(), b"OLDKEY")
        self.assertEqual((self.dir / "r.enc").read_bytes(), b"OLDENC")

    def test_failure_at_every_step_existing_files(self):
        # fsync calls: 1,2 stage temps; 3,4 write backups.  replace calls: 1,2 commit; 3 restore.
        cases = [("_fsync", {1}), ("_fsync", {2}), ("_fsync", {3}), ("_fsync", {4}),
                 ("_replace", {1}), ("_replace", {2})]
        for attr, fail in cases:
            with self.subTest(attr=attr, fail=fail):
                k, e = self.put("r.key", b"OLDKEY"), self.put("r.enc", b"OLDENC")
                with inject(attr, fail), self.assertRaises(ec.FileError) as cm:
                    ec.write_files_transactional(self.items(), approved_overwrite=[k, e])
                self.assertNotIsInstance(cm.exception, ec.PartialWriteError)
                self.assertIn("No files were changed", str(cm.exception)) \
                    if attr == "_replace" else None
                self.assert_originals()
                self.assertEqual(self.names(), ["r.enc", "r.key"])     # no tmp, no bak

    def test_failure_at_every_step_new_files(self):
        for attr, fail in [("_fsync", {1}), ("_fsync", {2}), ("_replace", {1}), ("_replace", {2})]:
            with self.subTest(attr=attr, fail=fail):
                with inject(attr, fail), self.assertRaises(ec.FileError):
                    ec.write_files_transactional(self.items())
                self.assertEqual(self.names(), [])    # first file created then removed

    def test_second_replace_fails_first_restored_not_deleted(self):
        k, e = self.put("r.key", b"OLDKEY"), self.put("r.enc", b"OLDENC")
        with inject("_replace", {2}), self.assertRaises(ec.FileError):
            ec.write_files_transactional(self.items(), approved_overwrite=[k, e])
        self.assert_originals()            # r.key was replaced, then restored from backup

    def test_rollback_failure_preserves_backups_and_reports(self):
        k, e = self.put("r.key", b"OLDKEY"), self.put("r.enc", b"OLDENC")
        with inject("_replace", {2, 3}), self.assertRaises(ec.PartialWriteError) as cm:
            ec.write_files_transactional(self.items(), approved_overwrite=[k, e])
        err = cm.exception
        self.assertEqual([p.name for p in err.new_state_paths], ["r.key"])
        self.assertEqual(len(err.backup_paths), 1)
        self.assertEqual(err.backup_paths[0].read_bytes(), b"OLDKEY")     # original preserved
        self.assertIn(str(err.backup_paths[0]), str(err))
        self.assertEqual((self.dir / "r.enc").read_bytes(), b"OLDENC")    # never replaced
        self.assertEqual((self.dir / "r.key").read_bytes(), b"NEWKEY")    # reported as new state
        strays = ec.find_stray_files([self.dir])
        self.assertEqual([s.name for s in strays], [err.backup_paths[0].name])

    def test_unapproved_existing_target_refused_before_any_change(self):
        k = self.put("r.key", b"OLDKEY")
        with self.assertRaises(ec.FileError):
            ec.write_files_transactional(self.items(), approved_overwrite=[])
        self.assertEqual(k.read_bytes(), b"OLDKEY")
        self.assertEqual(self.names(), ["r.key"])

    def test_target_appearing_after_confirmation_refused(self):
        items = self.items()
        self.put("r.enc", b"APPEARED")                # created after the plan was approved
        with self.assertRaises(ec.FileError):
            ec.write_files_transactional(items, approved_overwrite=[self.dir / "r.key"])
        self.assertEqual((self.dir / "r.enc").read_bytes(), b"APPEARED")
        self.assertFalse((self.dir / "r.key").exists())

    def test_duplicates_and_directories_refused(self):
        with self.assertRaises(ec.FileError):
            ec.write_files_transactional([(self.dir / "a", b"1"), (self.dir / "a", b"2")])
        (self.dir / "d").mkdir()
        with self.assertRaises(ec.FileError):
            ec.write_files_transactional([(self.dir / "d", b"1")], approved_overwrite=[self.dir / "d"])

    def test_undeletable_backup_is_a_note_not_an_error(self):
        k, e = self.put("r.key", b"OLDKEY"), self.put("r.enc", b"OLDENC")
        real = ec._unlink_quiet
        with mock.patch.object(ec, "_unlink_quiet",
                               lambda p: False if p.name.endswith(".bak") else real(p)):
            leftovers = ec.write_files_transactional(self.items(), approved_overwrite=[k, e])
        self.assertEqual(len(leftovers), 2)
        self.assertEqual((k.read_bytes(), e.read_bytes()), (b"NEWKEY", b"NEWENC"))


class Misc(StorageBase):
    def test_find_stray_files_reports_and_deletes_nothing(self):
        self.put(".a.txt.abcd.tmp", b"")
        self.put(".a.txt.abcd.bak", b"")
        self.put("normal.txt", b"")
        self.put("a.tmp.keep", b"")
        found = ec.find_stray_files([self.dir, self.dir / "missing"])
        self.assertEqual(sorted(p.name for p in found), [".a.txt.abcd.bak", ".a.txt.abcd.tmp"])
        self.assertEqual(len(self.names()), 4)

    def test_output_plan(self):
        a = self.put("a", b"")
        plan = ec.OutputPlan([a, self.dir / "b"])
        self.assertEqual(plan.existing(), [a])

    def test_key_path_for(self):
        self.assertEqual(ec.key_path_for(Path("x/report.txt.enc")).name, "report.txt.key")
        self.assertEqual(ec.key_path_for(Path("x/data.bin")).name, "data.bin.key")

    def test_default_decrypted_path(self):
        enc = Path("report.txt.enc")
        self.assertEqual(ec.default_decrypted_path(self.dir, enc), self.dir / "report.txt")
        self.put("report.txt", b"")
        self.assertEqual(ec.default_decrypted_path(self.dir, enc), self.dir / "report_decrypted.txt")
        self.put("report_decrypted.txt", b"")
        self.assertEqual(ec.default_decrypted_path(self.dir, enc), self.dir / "report_decrypted_2.txt")

    def test_read_b64_key_file(self):
        import base64
        good = self.put("k", base64.b64encode(bytes(32)) + b"\r\n")
        self.assertEqual(ec.read_b64_key_file(good, ".key"), bytes(32))
        for name, content in (("short", base64.b64encode(bytes(31))), ("junk", b"not base64!!"),
                              ("urlsafe", b"-" * 43 + b"="), ("empty", b"")):
            with self.subTest(name), self.assertRaises(ec.ValidationError):
                ec.read_b64_key_file(self.put(name, content), ".key")


if __name__ == "__main__":
    unittest.main()
