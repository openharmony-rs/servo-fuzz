"""Which interfaces and [Pref] members of the WebIDL model a build exposes, asked from the build itself.

The probe page checks every interface, namespace and [Pref] member and prints one `servo-fuzz-probe {json}` line.
Results are cached per build and servoshell version in data/idl/exposed-<build>-<version>.json.
"""

import json
import os
import re
import subprocess
from pathlib import Path

from .builds import Build
from .idl import IDL_DATA, MODEL_VERSION
from .runner import run
from .store import DATA

MARKER = "servo-fuzz-probe "

PAGE = """<!doctype html>
<script>
var names = %s;
var members = %s;
var result = {interfaces: {}, members: {}};
for (var name of names) {
  result.interfaces[name] = typeof self[name] !== "undefined";
}
for (var [iface, member, isStatic] of members) {
  var object = self[iface];
  var holder = iface === "Window" ? self : isStatic ? object : object && object.prototype;
  result.members[iface + "." + member] = !!holder && member in holder;
}
console.log("servo-fuzz-probe " + JSON.stringify(result));
</script>
"""


def page(model: dict) -> str:
    names, members = [], []
    for name, entry in sorted(model["interfaces"].items()):
        if entry["no_interface_object"]:
            continue
        names.append(name)
        names += entry["factories"]
        for member in entry["methods"] + entry["attributes"] + entry["statics"]:
            if member["pref"]:
                is_static = entry["namespace"] or member in entry["statics"] or member.get("static", False)
                members.append([name, member["name"], is_static])
    unique = sorted({tuple(m) for m in members})
    return PAGE % (json.dumps(names), json.dumps([list(m) for m in unique]))


def version(build: Build) -> str:
    result = subprocess.run([build.binary, "--version"], capture_output=True, text=True, env=build.environment(str(DATA / "work" / "version-asan")))
    match = re.search(r"Servo (\S+)", result.stdout)
    return match[1] if match else "unknown"


def cache_path(build: Build) -> Path:
    return IDL_DATA / f"exposed-{build.name}-{version(build)}.json"


def probe(build: Build, model: dict, timeout: float = 60) -> dict:
    work = DATA / "work" / f"probe-{build.name}"
    work.mkdir(parents=True, exist_ok=True)
    testcase = work / "probe.html"
    testcase.write_text(page(model))
    outcome = run(build, testcase, work / "run", timeout)
    for line in outcome.log.splitlines():
        if line.startswith(MARKER):
            result = json.loads(line[len(MARKER):])
            result["servo"] = model["servo"]
            result["built"] = int(os.stat(build.binary).st_mtime)
            return result
    raise RuntimeError(f"probe on {build.name} printed no result ({outcome.kind}):\n{outcome.log[-3000:]}")


def exposed(build: Build, model: dict, refresh: bool = False) -> dict:
    """The probe result for `build`, from the cache unless the binary or the model changed."""
    path = cache_path(build)
    if path.exists() and not refresh:
        cached = json.loads(path.read_text())
        if (cached.get("built") == int(os.stat(build.binary).st_mtime)
                and cached.get("servo") == model["servo"]
                and cached.get("model_version") == MODEL_VERSION):
            return cached
    result = probe(build, model)
    result["model_version"] = MODEL_VERSION
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=1, sort_keys=True))
    return result


def is_exposed(result: dict, model: dict, interface: str, member: dict | None = None) -> bool:
    entry = model["interfaces"][interface]
    if not entry["no_interface_object"] and not result["interfaces"].get(interface, False):
        return False
    if member is None or not member.get("pref"):
        return True
    return result["members"].get(f"{interface}.{member['name']}", False)
