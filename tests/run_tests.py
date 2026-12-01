"""Project test runner: runs the whole suite and saves a readable report.

    python -m tests

The report is written to Results/tests/test_results.txt (replacing the previous
one), whether the tests pass or fail. The exit status is non-zero on failure.
"""
from __future__ import annotations

import importlib.metadata
import platform
import sys
import time
import unittest
from dataclasses import dataclass
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_DIR / "Results" / "tests"
REPORT_NAME = "test_results.txt"

PASS, FAIL, ERROR, SKIP = "PASS", "FAIL", "ERROR", "SKIP"
_SEVERITY = {PASS: 0, SKIP: 1, FAIL: 2, ERROR: 3}


@dataclass
class Record:
    test_id: str
    description: str
    status: str
    seconds: float
    detail: str = ""        # traceback, or the reason for a skip


class RecordingResult(unittest.TextTestResult):
    """A TextTestResult that also remembers every test's outcome, time and detail."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records: list[Record] = []
        self._started: dict[str, float] = {}

    def startTest(self, test):
        self._started[test.id()] = time.perf_counter()
        super().startTest(test)

    def _add(self, test, status, detail="", description=None):
        took = time.perf_counter() - self._started.get(test.id(), time.perf_counter())
        self.records.append(Record(test.id(), description or test.shortDescription() or "",
                                   status, took, detail))

    def addSuccess(self, test):
        super().addSuccess(test)
        self._add(test, PASS)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._add(test, FAIL, self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err)
        self._add(test, ERROR, self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._add(test, SKIP, reason)

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:                         # successful subtests need no record of their own
            status = FAIL if issubclass(err[0], test.failureException) else ERROR
            detail = f"[{subtest}]\n" + self._exc_info_to_string(err, test)   # which parameters failed
            self._add(test, status, detail)


def collapse(records: list[Record]) -> list[Record]:
    """One record per test: the worst outcome wins, details of failed subtests are joined."""
    by_id: dict[str, Record] = {}
    order: list[str] = []
    for rec in records:
        cur = by_id.get(rec.test_id)
        if cur is None:
            by_id[rec.test_id] = Record(rec.test_id, rec.description, rec.status, rec.seconds, rec.detail)
            order.append(rec.test_id)
            continue
        if _SEVERITY[rec.status] > _SEVERITY[cur.status]:
            cur.status = rec.status
        cur.seconds = max(cur.seconds, rec.seconds)
        if rec.detail and rec.status in (FAIL, ERROR):
            cur.detail = (cur.detail + "\n" if cur.detail else "") + rec.detail
    return [by_id[i] for i in order]


def _version(package: str) -> str:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return "not installed"


def _module_of(test_id: str) -> str:
    parts = test_id.split(".")
    for i, part in enumerate(parts):          # module = everything before the TestCase class name
        if part[:1].isupper():
            return ".".join(parts[:i])
    return ".".join(parts[:-2])


def _short_name(test_id: str) -> str:
    parts = test_id.split(".")
    return ".".join(parts[-2:])


def render_report(records: list[Record], started: float, seconds: float, command: str) -> str:
    tests = collapse(records)
    counts = {s: sum(1 for t in tests if t.status == s) for s in (PASS, FAIL, ERROR, SKIP)}
    ok = counts[FAIL] == 0 and counts[ERROR] == 0
    lines = [
        "TEST RESULTS",
        "============",
        f"Run at:        {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started))}",
        f"Command:       {command}",
        f"Duration:      {seconds:.2f} s",
        f"Python:        {platform.python_version()}",
        f"cryptography:  {_version('cryptography')}",
        f"Platform:      {platform.platform()}",
        "",
        "SUMMARY",
        "-------",
        f"Total tests:   {len(tests)}",
        f"Passed:        {counts[PASS]}",
        f"Failed:        {counts[FAIL]}",
        f"Errors:        {counts[ERROR]}",
        f"Skipped:       {counts[SKIP]}",
        f"RESULT:        {'PASSED' if ok else 'FAILED'}",
        "",
        "RESULTS BY MODULE",
        "-----------------",
    ]
    modules: dict[str, list[Record]] = {}
    for t in tests:
        modules.setdefault(_module_of(t.test_id), []).append(t)
    for module in sorted(modules):
        group = modules[module]
        passed = sum(1 for t in group if t.status == PASS)
        lines += ["", f"{module}  ({len(group)} tests, {passed} passed)"]
        for t in sorted(group, key=lambda r: r.test_id):
            name = _short_name(t.test_id)
            extra = f"  - {t.detail}" if t.status == SKIP and t.detail else ""
            lines.append(f"  {t.status:<5} {name}  ({t.seconds:.3f} s){extra}")
    problems = [t for t in tests if t.status in (FAIL, ERROR)]
    lines += ["", "FAILURES AND ERRORS", "-------------------"]
    if not problems:
        lines.append("None.")
    for t in problems:
        lines += ["", f"{t.status}: {t.test_id}", t.detail.rstrip()]
    return "\n".join(lines) + "\n"


def write_report(path: Path, records: list[Record], started: float, seconds: float, command: str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_report(records, started, seconds, command), encoding="utf-8", newline="\n")
    return path


def run_suite(suite: unittest.TestSuite, results_dir: Path = RESULTS_DIR, command: str = "python -m tests",
              stream=None, verbosity: int = 1) -> tuple[unittest.TestResult, Path]:
    """Run `suite`, save the report into `results_dir`, and return (result, report path)."""
    runner = unittest.TextTestRunner(stream=stream or sys.stderr, verbosity=verbosity,
                                     resultclass=RecordingResult)
    started = time.time()
    t0 = time.perf_counter()
    result = runner.run(suite)
    path = write_report(Path(results_dir) / REPORT_NAME, result.records, started,
                        time.perf_counter() - t0, command)
    return result, path


def main(argv: list[str] | None = None) -> int:
    sys.path.insert(0, str(PROJECT_DIR))
    suite = unittest.defaultTestLoader.discover(str(PROJECT_DIR / "tests"), top_level_dir=str(PROJECT_DIR))
    result, path = run_suite(suite)
    print(f"\nTest report saved to {path}", file=sys.stderr)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
