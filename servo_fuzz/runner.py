"""One-shot runs: one servoshell process per testcase, `--exit` after the page is stable."""

import glob
import os
import shutil
import signal
import subprocess
import threading
import time
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .builds import ARGS, Build
from .signature import Classification, classify

# Matches the RSS limit the ASan builds run with.
DEFAULT_MEMORY_LIMIT_MB = 4096

NOISE = (
    "XDG_RUNTIME_DIR",
    "amdgpu:",
    "If they do, bad things may happen",
    "ALSA lib",
    "pw.conf",
    "[ALSOFT]",
)


@dataclass
class Outcome:
    build: str
    classification: Classification
    returncode: int | None
    seconds: float
    log: str

    @property
    def kind(self) -> str:
        return self.classification.kind

    @property
    def key(self) -> tuple[str, str]:
        return (self.classification.kind, self.classification.signature)

    @property
    def is_crash(self) -> bool:
        return self.kind not in ("ok", "timeout")


def _rss_mb(pid: int) -> float:
    try:
        resident_pages = int(Path(f"/proc/{pid}/statm").read_text().split()[1])
        return resident_pages * os.sysconf("SC_PAGE_SIZE") / 2**20
    except (OSError, IndexError, ValueError):
        pass
    # No /proc on macOS.
    result = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True)
    try:
        return int(result.stdout.strip()) / 1024
    except ValueError:
        return 0


def _wait(process: subprocess.Popen, timeout: float, memory_limit_mb: float | None) -> str | None:
    """Waits for `process`; kills it and returns "timeout" or "memory" when it runs too long or grows too big."""
    reason = None
    if memory_limit_mb is None:
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            reason = "timeout"
    else:
        deadline = time.monotonic() + timeout
        while reason is None and process.poll() is None:
            if time.monotonic() > deadline:
                reason = "timeout"
            elif _rss_mb(process.pid) > memory_limit_mb:
                reason = "memory"
            else:
                time.sleep(0.05)
    if reason:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
    return reason


class _QuietHandler(SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args) -> None:
        pass


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *args) -> None:
        pass


@contextmanager
def _serve(directory: Path):
    """Serves `directory` on a free local port for the duration of the context, and yields the port."""
    server = _QuietServer(("127.0.0.1", 0), partial(_QuietHandler, directory=str(directory)))
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _needs_origin(testcase: Path) -> bool:
    """`file:` has an opaque origin, so storage APIs and same-origin requests fail on it. `webidl` testcases call those."""
    try:
        with open(testcase, errors="replace") as f:
            head = f.read(1024)
    except OSError:
        return False
    return head.startswith("<!-- servo-fuzz webidl") or "\norigin: http\n" in head


def run(
    build: Build,
    testcase: Path,
    workdir: Path,
    timeout: float = 15,
    extra_args: list[str] = (),
    base_args: list[str] = ARGS,
    memory_limit_mb: float | None = None,
) -> Outcome:
    """Runs `testcase` (a file or URL) once; `workdir` receives the output and ASan reports.

    `base_args` replaces the fuzzing flags, and `memory_limit_mb` kills the run once its RSS exceeds it. Builds without
    ASan, which has its own limit, get `DEFAULT_MEMORY_LIMIT_MB`.
    """
    if memory_limit_mb is None and not build.asan:
        memory_limit_mb = DEFAULT_MEMORY_LIMIT_MB
    workdir = workdir.resolve()
    shutil.rmtree(workdir, ignore_errors=True)
    workdir.mkdir(parents=True)
    url = str(testcase) if "://" in str(testcase) else Path(testcase).resolve().as_uri()
    served = url.startswith("file:") and _needs_origin(Path(testcase))
    log_path = workdir / "output.log"
    start = time.monotonic()
    with _serve(Path(testcase).resolve().parent) if served else nullcontext() as port, open(log_path, "wb") as log:
        if served:
            url = f"http://127.0.0.1:{port}/{Path(testcase).name}"
        process = subprocess.Popen(
            [build.binary, *base_args, *extra_args, url],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            # Even --temporary-storage writes under the config directory and never removes it, and runs otherwise share cookies.
            env=build.environment(str(workdir / "asan")) | {"XDG_CONFIG_HOME": str(workdir / "config")},
            cwd=workdir,
            start_new_session=True,
        )
        killed = _wait(process, timeout, memory_limit_mb)
    timed_out = killed == "timeout"
    seconds = time.monotonic() - start
    output = log_path.read_text(errors="replace")
    output = "\n".join(line for line in output.splitlines() if not any(noise in line for noise in NOISE))
    report_paths = sorted(glob.glob(str(workdir / "asan.*")))
    reports = [Path(p).read_text(errors="replace") for p in report_paths]
    returncode = None if killed else process.returncode
    if killed == "memory":
        classification = Classification("oom", "rss-watchdog", f"RSS above {memory_limit_mb:g} MB, killed")
    else:
        classification = classify(output, reports, returncode, timed_out)
    log = output + "".join(f"\n==== {Path(name).name}\n{text}" for name, text in zip(report_paths, reports))
    return Outcome(build.name, classification, returncode, seconds, log)
