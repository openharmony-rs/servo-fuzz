"""Extracts a model of Servo's WebIDL (interfaces, members, argument types) for the `webidl` generator.

The model is plain JSON, written once per Servo commit: `python -m servo_fuzz idl-model`.
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from .builds import ROOT

IDL_DATA = ROOT / "data" / "idl"
CONDITIONAL_START = re.compile(r"\s*// skip-unless ([A-Z_]+) begin\n")
CONDITIONAL_END = re.compile(r"\s*// skip-unless ([A-Z_]+) end\n")
EVENT_HANDLERS = {"EventHandlerNonNull", "OnErrorEventHandlerNonNull", "OnBeforeUnloadEventHandlerNonNull"}
MATCH_ARM_RE = re.compile(r'local_name!\("([^"]+)"\) => make!\((\w+)')
PREF_FIELD_RE = re.compile(r"^\s*pub (\w+):", re.M)


def _webidl(servo_dir: Path):
    bindings = servo_dir / "components/script_bindings"
    for path in (bindings / "third_party/ply", bindings / "third_party/WebIDL/parser"):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    import WebIDL

    return WebIDL


def _type(t, WebIDL) -> dict:
    """A JSON description of an IDL type."""
    nullable = t.nullable()
    if nullable:
        t = t.inner
    if t.isUnion():
        result = {"k": "union", "of": [_type(m, WebIDL) for m in t.flatMemberTypes]}
    elif t.isSequence() or (hasattr(t, "isObservableArray") and t.isObservableArray()):
        result = {"k": "sequence", "of": _type(t.inner, WebIDL)}
    elif t.isRecord():
        result = {"k": "record", "of": _type(t.inner, WebIDL)}
    elif t.isPromise():
        result = {"k": "promise", "of": _type(t.inner, WebIDL)}
    elif t.isEnum():
        result = {"k": "enum", "name": t.inner.identifier.name, "values": list(t.inner.values())}
    elif t.isDictionary():
        result = {"k": "dictionary", "name": t.inner.identifier.name}
    elif t.isCallback():
        result = {"k": "callback", "name": t.callback.identifier.name}
    elif t.isCallbackInterface():
        result = {"k": "callback", "name": t.inner.identifier.name}
    elif t.isSpiderMonkeyInterface():
        result = {"k": "buffer", "name": WebIDL.IDLBuiltinType.PrettyNames[t._typeTag]}
    elif t.isInterface():
        result = {"k": "interface", "name": t.inner.identifier.name}
    elif t.isString():
        result = {"k": "string", "name": "ByteString" if t.isByteString() else "USVString" if t.isUSVString() else "DOMString"}
    elif t.isBoolean():
        result = {"k": "boolean"}
    elif t.isPrimitive():
        result = {"k": "number", "name": WebIDL.IDLBuiltinType.PrettyNames[t._typeTag]}
        if t.hasEnforceRange():
            result["enforce"] = True
        if t.hasClamp():
            result["clamp"] = True
    elif t.isAny():
        result = {"k": "any"}
    elif t.isObject():
        result = {"k": "object"}
    elif t.isUndefined():
        result = {"k": "undefined"}
    else:
        result = {"k": "any", "unknown": str(t)}
    if nullable:
        result["nullable"] = True
    return result


def _arguments(arguments, WebIDL) -> list[dict]:
    return [
        {"name": a.identifier.name, "type": _type(a.type, WebIDL), "optional": a.optional, "variadic": a.variadic}
        for a in arguments
    ]


def _pref(node) -> str | None:
    pref = node.getExtendedAttribute("Pref")
    return pref[0] if pref else None


def _signatures(method, WebIDL) -> list[dict]:
    return [{"args": _arguments(args, WebIDL), "returns": _type(returns, WebIDL)} for returns, args in method.signatures()]


def _interface(node, WebIDL) -> dict:
    entry = {
        "parent": node.parent.identifier.name if getattr(node, "parent", None) else None,
        "namespace": node.isNamespace(),
        "pref": _pref(node),
        "no_interface_object": bool(node.getExtendedAttribute("LegacyNoInterfaceObject")),
        "constructors": [],
        "factories": {},
        "methods": [],
        "attributes": [],
        "statics": [],
        "constants": {},
        "getters": {},
        "setters": {},
        "iterable": None,
        "stringifier": False,
    }
    ctor = node.ctor() if hasattr(node, "ctor") else None
    if ctor and not node.isNamespace() and not ctor.isHTMLConstructor():
        entry["constructors"] = [s["args"] for s in _signatures(ctor, WebIDL)]
    for factory in getattr(node, "legacyFactoryFunctions", []):
        entry["factories"][factory.identifier.name] = [s["args"] for s in _signatures(factory, WebIDL)]
    for member in node.members:
        if "Window" not in member.exposureSet:
            continue
        name = member.identifier.name
        if member.isConst():
            entry["constants"][name] = member.value.value
        elif member.isMaplikeOrSetlikeOrIterable():
            entry["iterable"] = {
                "type": member.maplikeOrSetlikeOrIterableType,
                "key": _type(member.keyType, WebIDL) if member.keyType else None,
                "value": _type(member.valueType, WebIDL) if member.valueType else None,
                "readonly": bool(getattr(member, "readonly", True)),
            }
        elif member.isMethod():
            if member.isLegacycaller():
                continue
            if member.isStringifier():
                entry["stringifier"] = True
            if member.isGetter() or member.isSetter():
                kind = "indexed" if member.isIndexed() else "named"
                signature = _signatures(member, WebIDL)[0]
                if member.isGetter():
                    entry["getters"][kind] = signature["returns"]
                else:
                    entry["setters"][kind] = signature["args"][-1]["type"]
            if name.startswith("__"):
                continue
            for signature in _signatures(member, WebIDL):
                item = {"name": name, **signature, "pref": _pref(member)}
                if member.isMaplikeOrSetlikeOrIterableMethod():
                    item["generated"] = True
                (entry["statics"] if member.isStatic() or node.isNamespace() else entry["methods"]).append(item)
        elif member.isAttr():
            item = {"name": name, "type": _type(member.type, WebIDL), "readonly": member.readonly, "pref": _pref(member)}
            if member.isStatic() or node.isNamespace():
                item["static"] = True
            if member.getExtendedAttribute("PutForwards"):
                item["forwards"] = member.getExtendedAttribute("PutForwards")[0]
            entry["attributes"].append(item)
    return entry


def _callback(node, WebIDL) -> dict:
    if isinstance(node, WebIDL.IDLCallback):
        signature = _signatures(node, WebIDL)[0]
        return {**signature, "interface": False, "method": None}
    method = next(m for m in node.members if m.isMethod() and not m.isStatic())
    return {**_signatures(method, WebIDL)[0], "interface": True, "method": method.identifier.name}


def parse_tags(create_rs: str) -> dict:
    """The element interface for each tag, from the match arms of Servo's `element/create.rs`."""
    tags = {}
    for namespace, function in (("svg", "fn create_svg_element"), ("html", "fn create_native_html_element")):
        start = create_rs.find(function)
        if start < 0:
            continue
        end = create_rs.find("\nfn ", start + 1)
        end2 = create_rs.find("\npub", start + 1)
        end = min(e for e in (end, end2, len(create_rs)) if e > 0)
        tags[namespace] = dict(MATCH_ARM_RE.findall(create_rs[start:end]))
    return tags


def parse_prefs(prefs_rs: str) -> list[str]:
    """The valid preference names: the field names of the `Preferences` struct, which the pref getters match on."""
    start = prefs_rs.find("pub struct Preferences {")
    if start < 0:
        return []
    end = prefs_rs.find("\n}", start)
    body = prefs_rs[start : end if end > 0 else len(prefs_rs)]
    return sorted(set(PREF_FIELD_RE.findall(body)))


def parse(servo_dir: Path, paths: list[Path]):
    WebIDL = _webidl(servo_dir)
    parser = WebIDL.Parser(tempfile.mkdtemp(prefix="servo-fuzz-webidl-"))
    for path in paths:
        contents = path.read_text(encoding="utf-8")
        lines, enabled = [], [True]
        for line in contents.splitlines(keepends=True):
            if CONDITIONAL_START.fullmatch(line):
                enabled.append(enabled[-1])
            elif CONDITIONAL_END.fullmatch(line):
                enabled.pop()
            elif enabled[-1]:
                lines.append(line)
        parser.parse("".join(lines), str(path))
    return parser.finish(), WebIDL


def build_model(servo_dir: Path, paths: list[Path] | None = None) -> dict:
    if paths is None:
        paths = sorted((servo_dir / "components/script_bindings/webidls").glob("*.webidl"))
    results, WebIDL = parse(servo_dir, paths)

    interfaces, dictionaries, callbacks = {}, {}, {}
    for node in results:
        if isinstance(node, WebIDL.IDLDictionary):
            members = []
            d = node
            while d:
                members += [
                    {"name": m.identifier.name, "type": _type(m.type, WebIDL), "required": not m.optional} for m in d.members
                ]
                d = d.parent
            dictionaries[node.identifier.name] = members
        elif isinstance(node, WebIDL.IDLCallback) or (isinstance(node, WebIDL.IDLInterface) and node.isCallback()):
            callbacks[node.identifier.name] = _callback(node, WebIDL)
        elif isinstance(node, (WebIDL.IDLInterface, WebIDL.IDLNamespace)):
            if "Window" in node.exposureSet:
                interfaces[node.identifier.name] = _interface(node, WebIDL)

    events = set()
    for entry in interfaces.values():
        for attribute in entry["attributes"]:
            if attribute["name"].startswith("on") and attribute["type"].get("name") in EVENT_HANDLERS:
                events.add(attribute["name"][2:])
    create_rs = servo_dir / "components/script/dom/element/create.rs"
    prefs_rs = servo_dir / "components/config/prefs.rs"
    return {
        "servo": git_head(servo_dir),
        "interfaces": interfaces,
        "dictionaries": dictionaries,
        "callbacks": callbacks,
        "tags": parse_tags(create_rs.read_text()) if create_rs.exists() else {},
        "events": sorted(events),
        "prefs": parse_prefs(prefs_rs.read_text()) if prefs_rs.exists() else [],
    }


def git_head(servo_dir: Path) -> str:
    result = subprocess.run(["git", "-C", str(servo_dir), "rev-parse", "--short=11", "HEAD"], capture_output=True, text=True)
    return result.stdout.strip() or "unknown"


# Bump when the model's shape changes, so stale caches from an older parser are ignored.
MODEL_VERSION = 2


def model_path(servo_dir: Path) -> Path:
    return IDL_DATA / f"model-v{MODEL_VERSION}-{git_head(servo_dir)}.json"


def write_model(servo_dir: Path, out: Path | None = None) -> tuple[dict, Path]:
    model = build_model(servo_dir)
    out = out or model_path(servo_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    temporary = out.with_suffix(f".{id(model)}.tmp")
    temporary.write_text(json.dumps(model, indent=1, sort_keys=True))
    temporary.replace(out)
    return model, out


def load_model(servo_dir: Path) -> dict:
    """The model for `servo_dir`'s commit, built on first use."""
    path = model_path(servo_dir)
    if path.exists():
        return json.loads(path.read_text())
    return write_model(servo_dir, path)[0]


def summary(model: dict) -> dict[str, int]:
    interfaces = model["interfaces"].values()
    return {
        "interfaces": len(model["interfaces"]),
        "namespaces": sum(i["namespace"] for i in interfaces),
        "dictionaries": len(model["dictionaries"]),
        "callbacks": len(model["callbacks"]),
        "constructors": sum(bool(i["constructors"]) for i in interfaces),
        "factories": sum(len(i["factories"]) for i in interfaces),
        "methods": sum(len(i["methods"]) for i in interfaces),
        "statics": sum(len(i["statics"]) for i in interfaces),
        "attributes": sum(len(i["attributes"]) for i in interfaces),
        "constants": sum(len(i["constants"]) for i in interfaces),
        "iterables": sum(bool(i["iterable"]) for i in interfaces),
        "getters": sum(len(i["getters"]) for i in interfaces),
        "html tags": len(model["tags"].get("html", {})),
        "svg tags": len(model["tags"].get("svg", {})),
        "events": len(model["events"]),
    }
