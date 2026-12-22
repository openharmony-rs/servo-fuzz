import tempfile
import unittest
from pathlib import Path
from unittest import mock

from servo_fuzz import repros
from servo_fuzz.runner import Outcome
from servo_fuzz.signature import Classification

HEADER = """<!-- servo-fuzz repro
expect: panic | mid > len | buffer_source.rs
expect: signal | signal 11
checked-expect: panic | attempt to subtract with overflow
prefs: dom_testutils_enabled=true dom_webgl2_enabled=true
memory-limit-mb: 2048
note: a: note, with colons
-->
<script>new AudioBuffer({ length: 1, sampleRate: 8000 });</script>
"""


def outcome(kind: str, summary: str) -> Outcome:
    return Outcome("build", Classification(kind, "", summary), None, 0.1, "")


class ReprosTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, text: str = HEADER) -> Path:
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_parse(self):
        repro = repros.parse(self.write("a.html"))
        self.assertEqual([str(e) for e in repro.expect], ["panic | mid > len | buffer_source.rs", "signal | signal 11"])
        self.assertEqual(repro.prefs, ["dom_testutils_enabled=true", "dom_webgl2_enabled=true"])
        self.assertEqual(repro.memory_limit_mb, 2048)
        self.assertFalse(repro.checked_only)
        self.assertEqual([str(e) for e in repro.expectations(checked=True)], ["panic | attempt to subtract with overflow"])

    def test_parse_profile(self):
        repro = repros.parse(self.write("p.html", "<!-- servo-fuzz repro\nexpect: asan\nprofile: asan\n-->"))
        self.assertTrue(repro.asan_only)
        self.assertFalse(repro.checked_only)

    def test_parse_rejects_unknown_keys(self):
        with self.assertRaises(ValueError):
            repros.parse(self.write("b.html", "<!-- servo-fuzz repro\nexpect: oom\nexpects: panic\n-->"))
        with self.assertRaises(ValueError):
            repros.parse(self.write("c.html", "<p>no header</p>"))

    def test_matches(self):
        expect = repros.Expectation.parse("panic | mid > len | buffer_source.rs")
        self.assertTrue(expect.matches(outcome("panic", "mid > len (components/script_bindings/buffer_source.rs:588, Script#1)")))
        self.assertFalse(expect.matches(outcome("panic", "mid > len (components/other.rs:1, Script#1)")))
        self.assertFalse(expect.matches(outcome("signal", "mid > len buffer_source.rs")))
        self.assertTrue(repros.Expectation.parse("oom").matches(outcome("oom", "RSS above 2048 MB, killed")))

    def test_collect_skips_archive(self):
        current = self.write("2026-10-24/a.html")
        self.write("archive/2026-10-21/b.html")
        with mock.patch.object(repros, "REPROS", self.directory), mock.patch.object(repros, "ARCHIVE", self.directory / "archive"):
            self.assertEqual(repros.collect([]), [current])
            self.assertEqual(len(repros.collect([self.directory / "archive"])), 1)


if __name__ == "__main__":
    unittest.main()
