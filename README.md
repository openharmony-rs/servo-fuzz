# servo-fuzz

Fuzzes Servo with generated pages on the QuickJS build (`js-quickjs`, ASan, tracing verifier). Each new crash is re-run on a SpiderMonkey build of the same Servo commit to decide whether Servo, QuickJS or the shim owns it.

## Setup

Needs Linux x86_64, Python 3.11, [uv](https://github.com/astral-sh/uv), clang with its ASan runtime (`libclang-rt-<version>-dev` on Debian and Ubuntu), and a Servo checkout whose mach has `--js-engine quickjs`: the `ohos-main` branch of [servo-ohos](https://github.com/openharmony-rs/servo-ohos), which builds QuickJS through [servo-quickjs](https://github.com/openharmony-rs/servo-quickjs).

```sh
uv venv .venv && uv pip install --python .venv/bin/python cffi lithium-reducer
git clone --depth 1 https://github.com/googleprojectzero/domato generators/domato
git clone --depth 1 https://github.com/sslab-gatech/freedom generators/freedom
git clone --depth 1 https://github.com/ChijinZ/Minerva generators/Minerva
SERVO=/path/to/servo bin/build.sh
cp builds.example.toml builds.toml                          # then set the paths
```

- `bin/build.sh` builds `qjs-asan` and `sm-asan` (`checked-release` with line tables, ASan) into `$TARGET_DIR/fuzz-<build>`; `TARGET_DIR` defaults to `$SERVO/target`. `FUZZ_CC`/`FUZZ_CXX` set the compilers (default `clang`/`clang++`), `BUILDS` picks a subset, and other variables (e.g. `LIBCLANG_PATH`) pass through to mach.
- `builds.toml` (not in git) lists the binaries the harness runs.
- `bin/asan-cc` instruments the C/C++ of target crates, which `mach --with-asan` misses on native builds.
- The SpiderMonkey build compiles SpiderMonkey from source with ASan.

## Use

```sh
.venv/bin/python -m servo_fuzz selftest                     # each oracle detected on both builds
.venv/bin/python -m servo_fuzz fuzz --workers 12 --duration 8h
.venv/bin/python -m servo_fuzz fuzz --generators webidl     # only the WebIDL call generator
.venv/bin/python -m servo_fuzz run [--log] page.html        # one run on the target build
.venv/bin/python -m servo_fuzz triage page.html             # record and triage a testcase
.venv/bin/python -m servo_fuzz retriage                     # all findings again, e.g. on new builds
.venv/bin/python -m servo_fuzz reduce --build sm-asan ID   # Lithium into findings/ID/reduced.html; again with --lithium=--attrs or =--symbol
.venv/bin/python -m servo_fuzz report                       # regenerate data/findings.md
.venv/bin/python -m servo_fuzz idl-model                    # write the WebIDL model to data/idl/
.venv/bin/python -m servo_fuzz probe                        # which interfaces/[Pref] members each build exposes
.venv/bin/python -m servo_fuzz validity --count 300         # measure the webidl generator's call validity
.venv/bin/python -m servo_fuzz verify-repros --build up-release repros/2026-10-24   # check one run's reproducers
```

## How it works

- **Runs:** one process per testcase: `servoshell --headless --exit --hard-fail`, with a 10 s timeout and its own config directory. Each worker generates its own batches (Domato, Freedom, Minerva, or `webidl`) and runs them.
- **The `webidl` generator** (`webidl.py`, `idl.py`, `probe.py`) emits a Domato JS grammar from Servo's own WebIDL: for every interface the build exposes it makes typed calls, constructors, factory functions, `createElement` for elements, attribute reads and writes, statics, iterable methods and getters, with a value of the right type for each argument. `idl-model` writes the parsed model, `probe` records which interfaces and `[Pref]` members a build exposes, and `validity` measures the share of calls that are valid. A denylist (`webidl_denylist.toml`) keeps out the crash helpers and the calls that navigate away or keep the page from settling. It also bounds or replaces values that trip known panics, adds creators for objects that generated lines can't make, and is reloaded by a running campaign when it changes. Each testcase carries its seed, the Servo commit and the harness commit in a header comment.
- **`webidl` pages run with a real origin and prepared objects:** they are served from `http://127.0.0.1`, because `file:` has an opaque origin on which storage APIs throw. A bootstrap in `webidl.py` opens an IndexedDB database and creates the objects that only exist behind promises or callbacks (WebGPU, CryptoKey, stream controllers, CSS rules, loaded media) before the testcase starts. A quarter of the pages also run their main block in a worker. The generator injects `TestUtils.gc()` calls.
- **Classification** (`signature.py`) into these kinds: `asan`, `verifier`, `qjs-assert`, `oom`, `stack-overflow`, `unimplemented` (a SpiderMonkey function the shim lacks), `panic`, `signal`, `exit`, `timeout` or `ok`. The signature is the kind plus the top frames, or the panic's file and normalized message.
- **ASan options:** ASan symbolizes reports with `llvm-symbolizer` from `PATH`; the harness unsets `DEBUGINFOD_URLS`, which made that take minutes per report. Fake stacks are off, because they trip stylo's stack-limit debug assertion.
- **Findings** (`data/findings/<id>/`): one per signature, with the first testcase, up to 5 more, logs and `finding.json`.
  - A new finding runs 3× alone on the target build and 3× on the reference build.
  - `servo` means the same signature on SpiderMonkey. `qjs-engine`, `qjs-shim` and `qjs-exposed` mean only QuickJS crashes, with QuickJS C code, the shim or Servo code on top of the stack. `flaky` means the crash didn't reproduce alone.
- **`known.toml`:** crashes with a known issue are counted but not triaged.
- **`data/findings.md`:** the index, regenerated every minute while fuzzing.

## Reproducers

`repros/<date>/` holds one minimal reproducer per bug found in the campaign of that date, for checking and reporting upstream. Fixed ones move to `repros/archive/<date>/`.

```sh
python3 -m servo_fuzz verify-repros --binary path/to/servoshell              # every dated folder, release build
python3 -m servo_fuzz verify-repros --checked --binary path/to/servoshell    # a checked-release or debug build
python3 -m servo_fuzz verify-repros --binary path/to/servoshell repros/2026-10-24
```

- `verify-repros` runs each file once with `servoshell --headless --exit` and the file's own prefs, and reports whether it still crashes as its header says. Files with `origin: http` are served from `http://127.0.0.1`. It skips `repros/archive/` unless that is named, and exits 1 if any file doesn't match.
- `--binary` needs only Python 3.11 and no `builds.toml`. `--build` takes a build from `builds.toml` instead.
- Runs without ASan are killed at a memory limit and count as `oom`.
- A reproducer that no longer crashes is reported as possibly fixed: move it to the archive.
- The header format is described in `servo_fuzz/repros.py`.

## License

MIT OR Apache-2.0. `known.toml` was seeded from the known-panic list of [fred-wang/servo-fuzzing](https://github.com/fred-wang/servo-fuzzing) (MIT). The generators are cloned separately and keep their own licenses.
