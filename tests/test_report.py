"""The test runner saves a readable report (requirement T5)."""
import io
import tempfile
import unittest
from pathlib import Path

from tests import run_tests as rt


def build_suite(*, include_failures=True):
    """Tiny throw-away suite. Classes are built inside the function so discovery ignores them."""
    def ok(self):
        pass

    def bad(self):
        self.assertEqual(1, 2, "numbers differ")

    def boom(self):
        raise RuntimeError("kaboom")

    def skipped(self):
        self.skipTest("no display here")

    def subs(self):
        for i in range(3):
            with self.subTest(i=i):
                self.assertNotEqual(i, 1)

    methods = {"test_passes": ok, "test_skipped": skipped}
    if include_failures:
        methods.update({"test_fails": bad, "test_errors": boom, "test_subtest_fails": subs})
    cls = type("Sample", (unittest.TestCase,), methods)
    return unittest.defaultTestLoader.loadTestsFromTestCase(cls)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name) / "Results" / "tests"       # does not exist yet

    def tearDown(self):
        self._tmp.cleanup()

    def run_it(self, suite):
        result, path = rt.run_suite(suite, self.dir, command="python -m tests", stream=io.StringIO())
        return result, path, path.read_text(encoding="utf-8")

    def test_report_is_written_and_directory_created(self):
        result, path, text = self.run_it(build_suite())
        self.assertEqual(path, self.dir / "test_results.txt")
        self.assertTrue(path.is_file())
        self.assertFalse(result.wasSuccessful())

    def test_failing_run_is_reported_in_full(self):
        _, _, text = self.run_it(build_suite())
        for needle in ("TEST RESULTS", "SUMMARY", "RESULTS BY MODULE", "FAILURES AND ERRORS",
                       "Run at:", "Python:", "cryptography:", "Platform:", "Command:       python -m tests",
                       "Duration:", "RESULT:        FAILED"):
            self.assertIn(needle, text)
        self.assertIn("Total tests:   5", text)
        self.assertIn("Passed:        1", text)
        self.assertIn("Failed:        2", text)           # test_fails and the failing subtest
        self.assertIn("Errors:        1", text)
        self.assertIn("Skipped:       1", text)
        self.assertIn("numbers differ", text)             # failure detail
        self.assertIn("kaboom", text)                     # error detail
        self.assertIn("RuntimeError", text)
        self.assertIn("no display here", text)            # skip reason is shown, not hidden
        for status, name in (("PASS", "test_passes"), ("FAIL", "test_fails"), ("ERROR", "test_errors"),
                             ("SKIP", "test_skipped"), ("FAIL", "test_subtest_fails")):
            line = [l for l in text.splitlines() if name in l and l.startswith("  ")]
            self.assertTrue(line, name)
            self.assertTrue(line[0].strip().startswith(status), line[0])

    def test_passing_run(self):
        result, _, text = self.run_it(build_suite(include_failures=False))
        self.assertTrue(result.wasSuccessful())
        self.assertIn("RESULT:        PASSED", text)
        self.assertIn("Failed:        0", text)
        self.assertIn("None.", text)

    def test_subtest_failure_counts_as_one_failed_test(self):
        result, _, _ = self.run_it(build_suite())
        tests = rt.collapse(result.records)
        self.assertEqual(len({t.test_id for t in tests}), len(tests))        # one record per test
        sub = [t for t in tests if t.test_id.endswith("test_subtest_fails")][0]
        self.assertEqual(sub.status, rt.FAIL)
        self.assertIn("i=1", sub.detail)

    def test_second_run_replaces_the_report(self):
        self.run_it(build_suite())
        _, _, text = self.run_it(build_suite(include_failures=False))
        self.assertNotIn("kaboom", text)
        self.assertIn("PASSED", text)
        self.assertEqual([p.name for p in self.dir.iterdir()], ["test_results.txt"])

    def test_report_grouped_by_module_and_readable_text(self):
        _, _, text = self.run_it(build_suite())
        self.assertIn("tests.test_report  (5 tests, 1 passed)", text)
        self.assertNotIn("\r", text)
        text.encode("ascii")                                  # plain readable text, no odd characters

    def test_default_location_is_results_tests(self):
        self.assertEqual(rt.RESULTS_DIR, rt.PROJECT_DIR / "Results" / "tests")
        self.assertEqual(rt.REPORT_NAME, "test_results.txt")

    def test_module_name_helpers(self):
        self.assertEqual(rt._module_of("tests.test_gui.GuiSmoke.test_x"), "tests.test_gui")
        self.assertEqual(rt._short_name("tests.test_gui.GuiSmoke.test_x"), "GuiSmoke.test_x")


if __name__ == "__main__":
    unittest.main()
