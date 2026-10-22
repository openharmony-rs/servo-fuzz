"""Turns the WebIDL model into a Domato JS grammar that makes typed calls to Servo's exposed web APIs.

`emit(model, exposed, denylist)` returns the grammar text, in the format of Domato's `rules/js.txt`. It
reuses Domato's `common.txt` and `jshelpers.txt` by absolute include, and runs with Domato's HTML and CSS
grammars and `template.html`.
"""

import random
import re
import sys
import threading
import tomllib
from pathlib import Path

from . import idl, probe
from .builds import ROOT
from .probe import is_exposed

DENYLIST = Path(__file__).resolve().parent / "webidl_denylist.toml"
DOMATO = ROOT / "generators/domato"

# Integer value ranges and the floats worth trying.
INTEGER_RANGES = {
    "byte": (-128, 127),
    "octet": (0, 255),
    "short": (-32768, 32767),
    "unsigned short": (0, 65535),
    "long": (-2147483648, 2147483647),
    "unsigned long": (0, 4294967295),
    "long long": (-9007199254740991, 9007199254740991),
    "unsigned long long": (0, 9007199254740991),
}
# Member names whose string arguments are a specific kind of string.
NAME_HINTS = {
    "selector": "<idl_s_selector>",
    "selectors": "<idl_s_selector>",
    "tagName": "<idl_s_tag>",
    "localName": "<idl_s_tag>",
    "qualifiedName": "<idl_s_tag>",
    "namespace": "<idl_s_ns>",
    "namespaceURI": "<idl_s_ns>",
    "url": "<idl_s_url>",
    "href": "<idl_s_url>",
    "src": "<idl_s_url>",
    "uri": "<idl_s_url>",
    "URL": "<idl_s_url>",
    "type": "<idl_event>",
}
NAMESPACES = {
    "html": "http://www.w3.org/1999/xhtml",
    "svg": "http://www.w3.org/2000/svg",
    "mathml": "http://www.w3.org/1998/Math/MathML",
    "xlink": "http://www.w3.org/1999/xlink",
}
BUFFER_VIEWS = ["Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
                "Int32Array", "Uint32Array", "Float32Array", "Float64Array", "DataView"]


class Denylist:
    def __init__(self, path: Path = DENYLIST):
        with open(path, "rb") as f:
            entries = tomllib.load(f)["deny"]
        self.interfaces = {e["target"] for e in entries if e["kind"] == "interface"}
        self.members = {e["target"] for e in entries if e["kind"] == "member"}
        self.names = {e["target"] for e in entries if e["kind"] == "name"}
        self.no_setters = {e["target"] for e in entries if e["kind"] == "setters_of"}

    def interface(self, name: str) -> bool:
        return name in self.interfaces

    def member(self, interface: str, name: str) -> bool:
        return name in self.names or f"{interface}.{name}" in self.members

    def setter(self, interface: str) -> bool:
        return interface in self.no_setters


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text)


def _access(receiver: str, member: str) -> str:
    """`receiver.member`, or bracket access for WebIDL names that aren't JS identifiers (e.g. `font-family`)."""
    if re.fullmatch(r"[A-Za-z_$][\w$]*", member):
        return f"{receiver}.{member}"
    return f'{receiver}["{member}"]'


class Emitter:
    """Builds the grammar text from the model, emitting only interfaces and members the build exposes."""

    def __init__(self, model: dict, exposed: dict, denylist: Denylist):
        self.model = model
        self.exposed = exposed
        self.deny = denylist
        self.interfaces = model["interfaces"]
        self.dictionaries = model["dictionaries"]
        self.callbacks = model["callbacks"]
        self.value_rules: dict[str, list[str]] = {}
        self.lines: list[str] = []
        self.helpers: list[str] = []
        self.extends: list[tuple[str, str]] = []
        self.creatable = self._creatable()

    # -- producibility and the set of interfaces that can be made as a variable --

    def _producible(self, t: dict, stack: frozenset = frozenset()) -> bool:
        if t.get("nullable"):
            return True
        k = t["k"]
        if k == "interface":
            return t["name"] in self.creatable
        if k == "dictionary":
            name = t["name"]
            if name in stack or name not in self.dictionaries:
                return name in self.dictionaries
            stack = stack | {name}
            return all(self._producible(m["type"], stack) for m in self.dictionaries[name] if m["required"])
        if k == "union":
            return any(self._producible(m, stack) for m in t["of"])
        return k not in ("undefined",)

    def _constructs(self, interface: str, entry: dict, creatable: set) -> bool:
        if entry["namespace"]:
            return False
        self.creatable = creatable  # _producible reads it

        def args_ok(args):
            return all(self._producible(a["type"]) for a in args if not a["optional"] and not a["variadic"])

        for signature in entry["constructors"]:
            if args_ok(signature):
                return True
        for signatures in entry["factories"].values():
            if any(args_ok(s) for s in signatures):
                return True
        return False

    def _creatable(self) -> set:
        creatable = {"Window", "Document"}
        for namespace in self.model["tags"].values():
            creatable.update(namespace.values())
        for name, entry in self.interfaces.items():
            if self._exposed(name) and self._constructs(name, entry, creatable):
                creatable.add(name)
        creatable = {c for c in creatable if c in self.interfaces and self._exposed(c)}

        changed = True
        while changed:
            changed = False
            self.creatable = creatable
            for name, entry in self.interfaces.items():
                if entry["namespace"] or not self._exposed(name):
                    continue
                if name not in creatable and self._constructs(name, entry, creatable):
                    creatable.add(name)
                    changed = True
                if name not in creatable:
                    continue
                for member in entry["methods"] + entry["attributes"] + entry["statics"]:
                    if not self._member_exposed(name, member):
                        continue
                    returned = member["type"] if "type" in member else member["returns"]
                    args = [] if "type" in member else member["args"]
                    if returned["k"] == "interface" and not returned.get("nullable"):
                        target = returned["name"]
                        if (
                            target in self.interfaces
                            and self._exposed(target)
                            and target not in creatable
                            and all(self._producible(a["type"]) for a in args if not a["optional"] and not a["variadic"])
                        ):
                            creatable.add(target)
                            changed = True
        self.creatable = creatable
        return creatable

    # -- exposure --

    def _exposed(self, interface: str) -> bool:
        return interface in self.interfaces and is_exposed(self.exposed, self.model, interface)

    def _member_exposed(self, interface: str, member: dict) -> bool:
        return is_exposed(self.exposed, self.model, interface, member)

    # -- value symbols --

    def _name(self, t: dict) -> str:
        if t.get("nullable"):
            inner = dict(t)
            inner.pop("nullable")
            return "idl_null_" + self._name(inner)
        k = t["k"]
        if k == "boolean":
            return "idl_boolean"
        if k == "number":
            return "idl_num_" + _slug(t["name"])
        if k == "string":
            return "idl_str_" + t["name"]
        if k == "enum":
            return "idl_enum_" + _slug(t["name"])
        if k == "interface":
            return t["name"]
        if k == "dictionary":
            return "idl_dict_" + t["name"]
        if k == "union":
            return "idl_union_" + "_".join(sorted(self._bare(m) for m in t["of"]))
        if k == "sequence":
            return "idl_seq_" + self._bare(t["of"])
        if k == "record":
            return "idl_rec_" + self._bare(t["of"])
        if k == "promise":
            return "idl_prom_" + self._bare(t["of"])
        if k == "buffer":
            return "idl_buf_" + t["name"]
        if k == "callback":
            return "idl_cb_" + t["name"]
        if k == "object":
            return "idl_object"
        return "idl_any"

    def _bare(self, t: dict) -> str:
        return self._name(t)

    def value(self, t: dict) -> str:
        """A `<symbol>` token that produces a value of type `t`, emitting its rules the first time."""
        sym = self._name(t)
        if sym not in self.value_rules and not (t["k"] == "interface" and not t.get("nullable")):
            self.value_rules[sym] = []
            self._emit_value(sym, t)
        return f"<{sym}>"

    def named_value(self, name: str, t: dict) -> str:
        if t["k"] == "string" and not t.get("nullable") and name in NAME_HINTS:
            return NAME_HINTS[name]
        if t["k"] == "interface" and not t.get("nullable"):
            return f"<{t['name']}>"
        return self.value(t)

    def _emit_value(self, sym: str, t: dict) -> None:
        rules = self.value_rules[sym]
        if t.get("nullable"):
            inner = dict(t)
            inner.pop("nullable")
            if self._producible(inner):
                token = self.value(inner)
                rules += [token, token, token, "null"]
            else:
                rules.append("null")
            return
        k = t["k"]
        if k == "boolean":
            rules += ["true", "false"]
        elif k == "number":
            rules += self._numbers(t["name"])
        elif k == "string":
            rules += self._strings(t["name"])
        elif k == "enum":
            rules += [f'"{v}"' for v in t["values"]] or ['""']
            rules.append('"not-a-valid-enum-value"')
        elif k == "dictionary":
            rules += self._dictionary(t["name"])
        elif k == "union":
            rules += [self.value(m) for m in t["of"] if self._producible(m)] or ["null"]
        elif k == "sequence":
            rules += self._sequence(t["of"])
        elif k == "record":
            rules += self._record(t["of"])
        elif k == "promise":
            inner = self.value(t["of"]) if self._producible(t["of"]) else ""
            rules += [f"Promise.resolve({inner})", "new Promise(function() {})"]
        elif k == "buffer":
            rules += self._buffer(t["name"])
        elif k == "callback":
            rules += self._callback(t["name"])
        elif k == "object":
            rules += ["<any>", "{}", "<idl_object_literal>"]
            self._static("idl_object_literal", ["{a: <idl_num_long>}", "{}"])
        else:
            rules += ["<any>", "<idl_num_long>", "<idl_str_DOMString>", "<boolean>", "null", "undefined", "{}"]

    def _numbers(self, name: str) -> list[str]:
        if name in INTEGER_RANGES:
            lo, hi = INTEGER_RANGES[name]
            rules = [f"<int min=0 max=10>", f"<int min={lo} max={hi}>", "0", "1", "-1", str(lo), str(hi)]
            if hi < 9007199254740991:
                rules.append(str(hi + 1))
            return rules
        rules = ["<float min=-1000 max=1000>", "0", "-0", "1.5", "-1.5", "1e300", "-1e300"]
        if name.startswith("unrestricted"):
            rules += ["NaN", "Infinity", "-Infinity"]
        return rules

    def _strings(self, name: str) -> list[str]:
        if name == "ByteString":
            return ['""', '"abc"', '"text/plain"', '"a=b; c=d"']
        rules = ['""', '"fuzz"', '"é中\U0001f600"', "<idl_s_selector>", "<idl_s_tag>"]
        rules.append("<idl_longstring>")
        self._static("idl_longstring", ['Array(4097).join("A")'])
        return rules

    def _dictionary(self, name: str) -> list[str]:
        members = self.dictionaries.get(name, [])
        required = [m for m in members if m["required"]]
        optional = [m for m in members if not m["required"] and self._producible(m["type"])]

        def literal(selected):
            return "{" + ", ".join(f"{self._key(m['name'])}: {self.named_value(m['name'], m['type'])}" for m in selected) + "}"

        rules = [literal(required)]
        if optional:
            rules.append(literal(required + optional))
        return rules

    def _sequence(self, inner: dict) -> list[str]:
        if not self._producible(inner):
            return ["[]"]
        item = self.value(inner)
        return ["[]", f"[{item}]", f"[{item}, {item}]", f"[{item}, {item}, {item}]"]

    def _record(self, value: dict) -> list[str]:
        if not self._producible(value):
            return ["{}"]
        item = self.value(value)
        return ["{}", f"{{{self._key('k0')}: {item}}}", f"{{{self._key('k0')}: {item}, {self._key('k1')}: {item}}}"]

    def _key(self, name: str) -> str:
        return f'"{name}"'

    def _buffer(self, name: str) -> list[str]:
        if name == "ArrayBuffer":
            return ["new ArrayBuffer(<idl_bufsize>)"]
        if name in ("ArrayBufferView", "BufferSource"):
            views = BUFFER_VIEWS + (["ArrayBuffer"] if name == "BufferSource" else [])
            return [self._typed_array(v) for v in views]
        return [self._typed_array(name)]

    def _typed_array(self, name: str) -> str:
        if name == "DataView":
            return "new DataView(new ArrayBuffer(<idl_bufsize>))"
        if name == "ArrayBuffer":
            return "new ArrayBuffer(<idl_bufsize>)"
        return f"new {name}(<idl_bufsize>)"

    def _callback(self, name: str) -> list[str]:
        cb = self.callbacks.get(name)
        rules = ["<eventhandler>"]
        if cb and cb["returns"]["k"] not in ("undefined", "promise") and self._producible(cb["returns"]):
            rules.append("function() { return " + self.value(cb["returns"]) + "; }")
        else:
            rules.append("function() {}")
        if cb and cb["interface"]:
            rules.append("{ " + cb["method"] + ": <eventhandler> }")
        return rules

    def _static(self, sym: str, rules: list[str]) -> None:
        if sym not in self.value_rules:
            self.value_rules[sym] = rules

    # -- arguments --

    def _arities(self, args: list[dict]) -> list[list[str]] | None:
        required, optional, variadic = [], [], None
        for a in args:
            if a["variadic"]:
                variadic = a
            elif a["optional"]:
                optional.append(a)
            else:
                required.append(a)
        if any(not self._producible(a["type"]) for a in required):
            return None
        base = [self.named_value(a["name"], a["type"]) for a in required]
        arities = [list(base)]
        acc = list(base)
        for a in optional:
            if not self._producible(a["type"]):
                break
            acc = acc + [self.named_value(a["name"], a["type"])]
            arities.append(list(acc))
        if variadic and self._producible(variadic["type"]):
            item = self.named_value(variadic["name"], variadic["type"])
            arities.append(acc + [item])
            arities.append(acc + [item, item, item])
        return arities[:5]

    # -- interface members --

    def _call(self, receiver: str, member: dict, capture: str | None = None) -> None:
        arities = self._arities(member["args"])
        if arities is None:
            return
        for arity in arities:
            call = f"{_access(receiver, member['name'])}({', '.join(arity)});"
            self.lines.append(f"<new {capture}> = {call}" if capture else call)

    def emit_interface(self, name: str, entry: dict) -> None:
        if self.deny.interface(name) or not self._exposed(name):
            return
        namespace = entry["namespace"]
        if entry["parent"] and entry["parent"] in self.interfaces and not namespace:
            self.extends.append((name, entry["parent"]))

        if not namespace:
            for signature in entry["constructors"]:
                arities = self._arities(signature)
                if arities is not None:
                    for arity in arities:
                        self.helpers.append(f"<new {name} nonrecursive> = new {name}({', '.join(arity)});")
            for factory, signatures in entry["factories"].items():
                for signature in signatures:
                    arities = self._arities(signature)
                    if arities is not None:
                        for arity in arities:
                            self.helpers.append(f"<new {name} nonrecursive> = {factory}({', '.join(arity)});")

        receiver = name if namespace else f"<{name}>"
        instance = name in self.creatable or namespace
        for member in entry["methods"]:
            if self.deny.member(name, member["name"]) or not self._member_exposed(name, member) or not instance:
                continue
            returned = member["returns"]
            capture = returned["name"] if returned["k"] == "interface" and returned["name"] in self.creatable else None
            self._call(receiver, member, capture)
        for member in entry["statics"]:
            if self.deny.member(name, member["name"]) or not self._member_exposed(name, member):
                continue
            returned = member["returns"]
            capture = returned["name"] if returned["k"] == "interface" and returned["name"] in self.creatable else None
            self._call(name, member, capture)
        for attribute in entry["attributes"]:
            self._attribute(name, receiver, attribute, instance)
        for kind in ("named", "indexed"):
            if kind in entry["getters"] and instance:
                index = "<idl_attrname>" if kind == "named" else "<int min=0 max=8>"
                target = entry["getters"][kind]
                capture = f"<new {target['name']}> = " if target["k"] == "interface" and target["name"] in self.creatable else ""
                self.lines.append(f"{capture}{receiver}[{index}];")

    def _attribute(self, interface: str, receiver: str, attribute: dict, instance: bool) -> None:
        if self.deny.member(interface, attribute["name"]):
            return
        if not self._member_exposed(interface, attribute):
            return
        static = attribute.get("static")
        target = interface if static else receiver
        access = _access(target, attribute["name"])
        if static or instance:
            if attribute["type"]["k"] == "interface" and attribute["type"]["name"] in self.creatable:
                self.lines.append(f"<new {attribute['type']['name']}> = {access};")
            else:
                self.lines.append(f"{access};")
        if attribute["readonly"] or self.deny.setter(interface) or not (static or instance):
            return
        if not self._producible(attribute["type"]):
            return
        self.lines.append(f"{access} = {self.named_value(attribute['name'], attribute['type'])};")

    # -- static value blocks and assembly --

    def _preamble(self) -> list[str]:
        tags = sorted({tag for ns in self.model["tags"].values() for tag in ns})
        events = self.model["events"] or ["click"]
        lines = [
            "<idl_bufsize> = <int min=0 max=4096>",
            "<idl_bufsize> = 0",
            "<idl_bufsize> = 1",
            "<idl_bufsize> = 8",
        ]
        # Vocabulary that js.txt would normally provide, defined here so the grammar stands alone.
        lines += [f"<eventhandler> = eventhandler{i}" for i in range(1, 6)]
        lines += [f'<idl_attrname> = "{a}"' for a in ("id", "class", "style", "href", "src", "title", "data-x", "name", "type")]
        lines += [
            "<idl_selector> = *",
            "<idl_selector> = <idl_s_tag_raw>",
            "<idl_selector> = <idl_s_tag_raw> <idl_s_tag_raw>",
            "<idl_selector> = <hash>frag",
            "<idl_selector> = .cls",
            "<idl_selector> = :not(<idl_s_tag_raw>)",
            "<idl_selector> = <idl_s_tag_raw>:nth-child(<int min=0 max=5>)",
        ]
        lines += [f'<idl_event> = "{e}"' for e in events]
        lines += [f'<idl_s_tag> = "{t}"' for t in tags] or ['<idl_s_tag> = "div"']
        lines += [f"<idl_s_tag_raw> = {t}" for t in tags] or ["<idl_s_tag_raw> = div"]
        lines.append('<idl_s_selector> = "<idl_selector>"')
        lines += [f'<idl_s_ns> = "{uri}"' for uri in NAMESPACES.values()]
        lines += ["<idl_s_ns> = null"]
        lines += [
            '<idl_s_url> = "about:blank"',
            '<idl_s_url> = "data:text/html,<idl_lt>p<idl_gt>x"',
            '<idl_s_url> = "<hash>frag"',
            '<idl_s_url> = "/path"',
            '<idl_s_url> = "x"',
            "<idl_lt> = <lt>",
            "<idl_gt> = <gt>",
        ]
        return lines

    def text(self) -> str:
        for name, entry in sorted(self.interfaces.items()):
            self.emit_interface(name, entry)

        out = [
            f"# Generated by servo_fuzz from Servo WebIDL {self.model['servo']}. Do not edit.",
            "<root root=true> = <lines count=1000>",
            "!lineguard try { <line> } catch(e) { }",
            f"!include {DOMATO}/rules/common.txt",
            "",
        ]
        out += self._preamble()
        out.append("")
        for sym in sorted(self.value_rules):
            for rule in self.value_rules[sym]:
                out.append(f"<{sym}> = {rule}")
        out.append("")
        for child, parent in sorted(set(self.extends)):
            out.append(f"!extends {child} {parent}")
        out += ["", "!begin lines", "<new Window> = window;", "<new Document> = document;"]
        out += self.lines
        out.append("!end lines")
        out += ["", "!begin helperlines"]
        out += self._element_creators()
        out += self.helpers
        out += ["!end helperlines", ""]
        return "\n".join(out)

    def _element_creators(self) -> list[str]:
        creators = []
        for namespace, table in self.model["tags"].items():
            for tag, interface in table.items():
                if interface not in self.creatable:
                    continue
                if namespace == "html":
                    creators.append(f'<new {interface} nonrecursive> = document.createElement("{tag}");')
                else:
                    uri = NAMESPACES[namespace]
                    creators.append(f'<new {interface} nonrecursive> = document.createElementNS("{uri}", "{tag}");')
        return creators


def emit(model: dict, exposed: dict, denylist: Denylist | None = None) -> str:
    return Emitter(model, exposed, denylist or Denylist()).text()


# -- Domato driver: load the generated JS grammar and produce testcases --

_drivers: dict[str, "Driver"] = {}
_lock = threading.Lock()


def _domato():
    if str(DOMATO) not in sys.path:
        sys.path.insert(0, str(DOMATO))
    import generator
    import grammar

    return grammar, generator


def grammar_file(build, model: dict) -> Path:
    """The generated JS grammar for `build`, written once per build and Servo commit (gitignored cache)."""
    path = idl.IDL_DATA / f"servo-js-{build.name}-{model['servo']}.txt"
    if not path.exists():
        exposed = probe.exposed(build, model)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(emit(model, exposed))
    return path


class Driver:
    """Loads the JS grammar and Domato's HTML/CSS grammars once, then generates seeded testcases."""

    def __init__(self, build):
        grammar, generator = _domato()
        self.generator = generator
        self.model = idl.load_model(Path(build.servo_dir))
        self.servo = self.model["servo"]
        self.harness = _harness_commit()
        js = grammar_file(build, self.model)
        self.js = grammar.Grammar()
        if self.js.parse_from_file(str(js)):
            raise RuntimeError(f"errors parsing generated grammar {js}")
        self.html = grammar.Grammar()
        self.html.parse_from_file(str(DOMATO / "rules/html.txt"))
        self.css = grammar.Grammar()
        self.css.parse_from_file(str(DOMATO / "rules/css.txt"))
        self.html.add_import("cssgrammar", self.css)
        self.js.add_import("cssgrammar", self.css)
        self.template = (DOMATO / "template.html").read_text()

    def sample(self, seed: int) -> str:
        random.seed(seed)
        body = self.generator.generate_new_sample(self.template, self.html, self.css, self.js)
        header = f"<!-- servo-fuzz webidl seed={seed} servo={self.servo} harness={self.harness} -->\n"
        return header + body


def _harness_commit() -> str:
    return idl.git_head(ROOT)


def generate(count: int, out: Path, build) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    with _lock:
        driver = _drivers.get(build.name)
        if driver is None:
            driver = _drivers[build.name] = Driver(build)
        files = []
        for i in range(count):
            seed = random.randrange(1 << 63)
            html = driver.sample(seed)
            path = out / f"webidl-{i:05d}.html"
            path.write_text(html)
            files.append(path)
    return files
