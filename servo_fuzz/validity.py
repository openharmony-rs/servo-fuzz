"""Measures how valid the webidl generator's calls are, from the per-testcase `servo-fuzz-stats` lines."""

import json
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import generators, probe, webidl
from .builds import Build
from .idl import load_model
from .runner import run
from .store import DATA

STATS_RE = re.compile(r"servo-fuzz-stats (\{.*\})")
# Throw kinds that mean the call never reached the member's implementation.
FAILED_CONVERSION = ("type_error", "null_receiver", "reference_error")


@dataclass
class Report:
    runs: int = 0
    with_stats: int = 0
    crashes: int = 0
    timeouts: int = 0
    crash_signatures: Counter = field(default_factory=Counter)
    attempts: Counter = field(default_factory=Counter)
    throws: Counter = field(default_factory=Counter)
    member_attempts: Counter = field(default_factory=Counter)
    member_failed: Counter = field(default_factory=Counter)
    member_type_errors: Counter = field(default_factory=Counter)

    def add(self, stats: dict) -> None:
        self.with_stats += 1
        self.attempts.update(stats.get("attempts", {}))
        self.throws.update(stats.get("throws", {}))
        for label, counts in stats.get("members", {}).items():
            self.member_type_errors[label] += counts.get("type_error", 0)
            self.member_failed[label] += sum(counts.get(k, 0) for k in FAILED_CONVERSION)
        for label, n in stats.get("attempts", {}).items():
            self.member_attempts[label] += n

    def reached(self) -> set[str]:
        return {label for label, n in self.member_attempts.items() if n > self.member_failed.get(label, 0)}

    def lines(self) -> int:
        return sum(self.attempts.values())


def _stats(log: str) -> dict | None:
    matches = STATS_RE.findall(log)
    return json.loads(matches[-1]) if matches else None


def measure(build: Build, count: int, timeout: float, workers: int = 8, lines: int = 200) -> tuple[Report, set[str]]:
    model = load_model(Path(build.servo_dir))
    universe = webidl.label_set(model, probe.exposed(build, model))
    work = DATA / "work" / "validity"
    testcases = generators.generate("webidl", count, work / "pages", build, stats=True, lines=lines)
    report = Report()

    def once(index_testcase):
        index, testcase = index_testcase
        return run(build, testcase, work / f"run-{index}", timeout)

    with ThreadPoolExecutor(workers) as pool:
        for outcome in pool.map(once, enumerate(testcases)):
            report.runs += 1
            report.crashes += outcome.is_crash
            report.timeouts += outcome.kind == "timeout"
            if outcome.is_crash:
                report.crash_signatures[f"{outcome.kind}: {outcome.classification.summary[:120]}"] += 1
            stats = _stats(outcome.log)
            if stats:
                report.add(stats)
    return report, universe


def format_report(report: Report, universe: set[str]) -> str:
    lines = report.lines() or 1
    reached = report.reached()
    out = [
        f"runs {report.runs}, with stats {report.with_stats}, crashes {report.crashes}, timeouts {report.timeouts}",
        f"lines executed: {report.lines()}",
        f"conversion TypeErrors: {report.throws.get('type_error', 0)} ({report.throws.get('type_error', 0) / lines:.1%})  [target < 5%]",
        f"null/undefined receivers: {report.throws.get('null_receiver', 0)} ({report.throws.get('null_receiver', 0) / lines:.1%})  [target < 10%]",
        f"ReferenceErrors: {report.throws.get('reference_error', 0)} ({report.throws.get('reference_error', 0) / lines:.1%})  [target 0]",
        f"members reached: {len(reached)}/{len(universe)} ({len(reached) / max(len(universe), 1):.1%})  [target > 80%]",
        "",
        "throws by kind:",
    ]
    for kind, n in report.throws.most_common():
        out.append(f"  {kind:24} {n} ({n / lines:.1%})")
    out.append("")
    out.append("top members by conversion TypeError:")
    for label, n in report.member_type_errors.most_common(25):
        out.append(f"  {label:50} {n}")
    out.append("")
    out.append("top crash signatures (these truncate runs and lower the reached fraction):")
    for signature, n in report.crash_signatures.most_common(25):
        out.append(f"  {n:4} {signature}")
    missed = sorted(universe - reached)
    out.append("")
    out.append(f"never reached ({len(missed)}):")
    out.append("  " + ", ".join(missed[:60]) + (" ..." if len(missed) > 60 else ""))
    return "\n".join(out)
