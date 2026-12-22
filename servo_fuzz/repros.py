"""Minimal reproducers in repros/<date>/, one per bug, checked against a servoshell with `verify-repros`.

Each file starts with a header comment:

    <!-- servo-fuzz repro
    expect: panic | mid > len | components/script_bindings/buffer_source.rs
    checked-expect: panic | attempt to subtract with overflow | audiobuffer.rs
    prefs: dom_testutils_enabled=true
    memory-limit-mb: 2048
    profile: checked
    note: anything a reader of the issue should know
    issue: https://github.com/servo/servo/issues/…
    -->

- `expect`: the outcome kind (`panic`, `signal`, `oom`, …), then substrings of its summary. Several lines are
  alternatives.
- `checked-expect`: replaces `expect` when verifying a build with debug assertions and overflow checks.
- `profile: checked`: the bug only crashes such builds, so it is skipped on release builds. `profile: asan`: only ASan
  detects it, so it is skipped on builds without ASan.
- `prefs`: passed as `--pref`, in addition to `--headless --exit`.
- `memory-limit-mb`: RSS above which a run without ASan is killed and counts as `oom` (default 4096).
- `experimental: true`: the bug needs a feature behind `--enable-experimental-web-platform-features`, which is passed too.
- `origin: http`: `verify-repros` serves the file from `http://127.0.0.1`, as the bug needs a real origin. By hand, use any local
  web server, e.g. `python3 -m http.server`.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from .builds import ROOT, Build
from .runner import Outcome, run

REPROS = ROOT / "repros"
ARCHIVE = REPROS / "archive"
HEADER_RE = re.compile(r"<!--\s*servo-fuzz repro\n(?P<body>.*?)-->", re.S)
KEYS = {"expect", "checked-expect", "prefs", "memory-limit-mb", "profile", "origin", "experimental", "note", "issue"}
DEFAULT_MEMORY_LIMIT_MB = 4096


@dataclass
class Expectation:
    kind: str
    parts: list[str]

    @classmethod
    def parse(cls, text: str) -> "Expectation":
        kind, *parts = [part.strip() for part in text.split(" | ")]
        return cls(kind, parts)

    def matches(self, outcome: Outcome) -> bool:
        return outcome.kind == self.kind and all(part in outcome.classification.summary for part in self.parts)

    def __str__(self) -> str:
        return " | ".join([self.kind, *self.parts])


@dataclass
class Repro:
    path: Path
    expect: list[Expectation]
    checked_expect: list[Expectation] = field(default_factory=list)
    prefs: list[str] = field(default_factory=list)
    experimental: bool = False
    memory_limit_mb: float = DEFAULT_MEMORY_LIMIT_MB
    checked_only: bool = False
    asan_only: bool = False

    def expectations(self, checked: bool) -> list[Expectation]:
        return self.checked_expect if checked and self.checked_expect else self.expect


def parse(path: Path) -> Repro:
    match = HEADER_RE.search(path.read_text(errors="replace"))
    if not match:
        raise ValueError(f"{path}: no `servo-fuzz repro` header")
    values: dict[str, list[str]] = {}
    for line in filter(None, (line.strip() for line in match["body"].splitlines())):
        key, colon, value = (part.strip() for part in line.partition(":"))
        if not colon or key not in KEYS:
            raise ValueError(f"{path}: unknown header line {line!r}")
        values.setdefault(key, []).append(value)
    if "expect" not in values:
        raise ValueError(f"{path}: no `expect` line")
    return Repro(
        path=path,
        expect=[Expectation.parse(text) for text in values["expect"]],
        checked_expect=[Expectation.parse(text) for text in values.get("checked-expect", [])],
        prefs=[pref for text in values.get("prefs", []) for pref in text.split()],
        experimental=bool(values.get("experimental")),
        memory_limit_mb=float(values.get("memory-limit-mb", [DEFAULT_MEMORY_LIMIT_MB])[-1]),
        checked_only=values.get("profile", [""])[-1] == "checked",
        asan_only=values.get("profile", [""])[-1] == "asan",
    )


def collect(paths: list[Path]) -> list[Path]:
    """The reproducers in `paths` (files or folders); by default every dated folder, without the archive."""
    if not paths:
        return sorted(path for path in REPROS.rglob("*.html") if ARCHIVE not in path.parents)
    return [file for path in paths for file in (sorted(path.rglob("*.html")) if path.is_dir() else [path])]


def verify(build: Build, files: list[Path], checked: bool, timeout: float, workdir: Path) -> int:
    """Runs each reproducer once on `build` and prints whether it still crashes as expected; returns the misses."""
    misses = 0
    for path in files:
        repro = parse(path)
        name = path.resolve().relative_to(REPROS) if REPROS in path.resolve().parents else path
        if repro.checked_only and not checked:
            print(f"{name}: skipped, only crashes builds with debug assertions (--checked)")
            continue
        if repro.asan_only and not build.asan:
            print(f"{name}: skipped, only detected by ASan")
            continue
        outcome = run(
            build,
            path,
            workdir,
            timeout,
            base_args=["--headless", "--exit", *(["--enable-experimental-web-platform-features"] if repro.experimental else []), *(f"--pref={pref}" for pref in repro.prefs)],
            memory_limit_mb=None if build.asan else repro.memory_limit_mb,
        )
        got = f"{outcome.kind} {outcome.classification.summary}".strip()
        if any(expectation.matches(outcome) for expectation in repro.expectations(checked)):
            print(f"{name}: reproduces: {got} [{outcome.seconds:.1f}s]")
            continue
        misses += 1
        expected = " or ".join(str(expectation) for expectation in repro.expectations(checked))
        verdict = "no longer crashes (fixed? move it to repros/archive/)" if not outcome.is_crash else "crashes differently"
        print(f"{name}: {verdict}: got {got}, expected {expected} [{outcome.seconds:.1f}s]")
    return misses
