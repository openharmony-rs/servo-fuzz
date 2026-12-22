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
from .generators import guard_body_preamble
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
METHOD_WEIGHT = 2
GC_PROBABILITY = 0.005
# Argument names whose string value is a specific kind of string, on any interface.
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
    "pref_name": "<idl_s_pref>",
}
# Hints keyed on "Interface.member" (for an argument, or for an attribute by its own name), where the
# generic name hints would be wrong (e.g. `type` is an event name only on the event methods).
MEMBER_HINTS = {
    "EventTarget.addEventListener": {"type": "<idl_event>"},
    "EventTarget.removeEventListener": {"type": "<idl_event>"},
    "Document.createEvent": {"interface_": "<idl_event_iface>"},
    "Document.execCommand": {"commandId": "<idl_command>"},
    "Element.setAttribute": {"name": "<idl_attrname>"},
    "Element.getAttribute": {"name": "<idl_attrname>"},
    "Element.removeAttribute": {"name": "<idl_attrname>"},
    "Element.hasAttribute": {"name": "<idl_attrname>"},
    "Element.toggleAttribute": {"name": "<idl_attrname>"},
    "HTMLInputElement.type": {"type": "<idl_input_type>"},
}
# getContext context ids and the interface each can yield (the first that the return union offers).
CONTEXT_IDS = {
    "2d": ("CanvasRenderingContext2D", "OffscreenCanvasRenderingContext2D"),
    "bitmaprenderer": ("ImageBitmapRenderingContext",),
    "webgl": ("WebGLRenderingContext",),
    "experimental-webgl": ("WebGLRenderingContext",),
    "webgl2": ("WebGL2RenderingContext",),
    # "webgpu" omitted: canvas.getContext("webgpu") panics unconditionally (htmlcanvaselement.rs,
    # "Failed to get WebGPU channel: Disconnected") and the rest of WebGPU is async-only anyway.
}
FRESH_CANVAS = {"HTMLCanvasElement": 'document.createElement("canvas")', "OffscreenCanvas": "new OffscreenCanvas(256, 256)"}
CONTEXT_TYPES = {typ for types in CONTEXT_IDS.values() for typ in types}
INPUT_TYPES = ["text", "checkbox", "radio", "number", "range", "date", "time", "color", "file",
               "hidden", "submit", "button", "image", "email", "password", "url", "search", "tel"]
MIME_TYPES = ["", "text/plain", "text/html", "image/png", "image/jpeg", "application/json"]
COMMANDS = ["bold", "italic", "underline", "insertText", "delete", "selectAll", "undo", "redo",
            "createLink", "formatBlock", "insertHTML"]
EVENT_IFACES = ["Event", "CustomEvent", "MouseEvent", "KeyboardEvent", "UIEvent", "HTMLEvents"]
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
        self.bounded = {e["target"] for e in entries if e["kind"] == "bounded"}
        self.values = {e["target"]: e["value"] for e in entries if e["kind"] == "value"}
        self.creators = [(e["target"], e["value"]) for e in entries if e["kind"] == "creator"]
        self.rules = [(e["target"], e["value"]) for e in entries if e["kind"] == "rule"]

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

    def __init__(self, model: dict, exposed: dict, denylist: Denylist, stats: bool = False):
        self.model = model
        self.exposed = exposed
        self.deny = denylist
        self.stats = stats
        self.interfaces = model["interfaces"]
        self.dictionaries = model["dictionaries"]
        self.callbacks = model["callbacks"]
        self.value_rules: dict[str, list[str]] = {}
        self.lines: list[str] = []
        self.helpers: list[str] = []
        self.extends: list[tuple[str, str]] = []
        self.labels: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.creatable = self._creatable()

    def _line(self, label: str, recv: str | None, body: str) -> str:
        """In stats mode, prefix `body` so the lineguard can attribute a throw to `label` and tell a null
        receiver (recv is the receiver token, re-used via a shared id) from an argument-conversion error."""
        if not self.stats:
            return body
        self.labels.add(label)
        return f'__at("{label}"); __stats.__recv = {recv if recv is not None else "1"}; {body}'

    def _capture(self, t: dict) -> str | None:
        """The interface name to capture a result into, for any interface we can make (nullable included:
        Domato guards each new variable with `if (!v) v = GetVariable(...)`)."""
        if t["k"] == "interface" and t["name"] in self.creatable:
            return t["name"]
        return None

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

    def _returned_interfaces(self, t: dict, member: str = "") -> list[str]:
        """Interface names a return can yield. A union only counts for getContext, the one place we capture
        each of its members (other union returns would add uncreatable types with no creator line)."""
        if t["k"] == "interface":
            return [t["name"]]
        if t["k"] == "union" and member == "getContext":
            # Only the context types we emit a creator for (CONTEXT_IDS); others would be orphans.
            return [m["name"] for m in t["of"] if m["k"] == "interface" and m["name"] in CONTEXT_TYPES]
        return []

    def _creatable(self) -> set:
        creatable = {"Window", "Document"}
        for namespace in self.model["tags"].values():
            creatable.update(namespace.values())
        creatable.update(name for name, _ in self.deny.creators)
        for name, entry in self.interfaces.items():
            if self._exposed(name) and self._constructs(name, entry, creatable):
                creatable.add(name)
        creatable = {c for c in creatable if c in self.interfaces and self._exposed(c)}
        # Interfaces with a genuine variable (constructor or captured return), as opposed to the ancestor
        # aliases below. Only a genuine interface can source an alias, so its creator is never circular.
        genuine = set(creatable)

        changed = True
        while changed:
            changed = False
            self.creatable = creatable
            for name, entry in self.interfaces.items():
                if entry["namespace"] or not self._exposed(name):
                    continue
                if name not in creatable and self._constructs(name, entry, creatable):
                    creatable.add(name)
                    genuine.add(name)
                    changed = True
                if name not in creatable:
                    continue
                for member in entry["methods"] + entry["attributes"] + entry["statics"]:
                    if not self._member_exposed(name, member) or self.deny.member(name, member["name"]):
                        continue
                    returned = member["type"] if "type" in member else member["returns"]
                    args = [] if "type" in member else member["args"]
                    if any(not self._producible(a["type"]) for a in args if not a["optional"] and not a["variadic"]):
                        continue
                    for target in self._returned_interfaces(returned, member["name"]):
                        if target in self.interfaces and self._exposed(target) and target not in creatable:
                            creatable.add(target)
                            genuine.add(target)
                            changed = True

            # A genuine interface's variable can stand in for its ancestors (Domato `!extends`), so mark
            # them creatable and let the next pass follow their members too. Each ancestor gets an alias
            # creator from a genuine descendant, so a receiver always exists; sorted iteration stays
            # deterministic. Done inside the fixpoint so an ancestor's own return values are captured.
            for name in sorted(genuine):
                parent = self.interfaces[name]["parent"]
                while parent and parent in self.interfaces and self._exposed(parent):
                    if parent not in creatable:
                        self.aliases.setdefault(parent, name)
                        creatable.add(parent)
                        changed = True
                    parent = self.interfaces[parent]["parent"]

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

    def named_value(self, name: str, t: dict, where: str = "") -> str:
        key = f"{where}.{name}"
        if key in self.deny.values:
            return self.deny.values[key]
        if t["k"] == "number" and not t.get("nullable") and (where in self.deny.bounded or key in self.deny.bounded):
            return self._bounded_number(t["name"])
        if t["k"] == "string" and not t.get("nullable"):
            hint = MEMBER_HINTS.get(where, {}).get(name) or NAME_HINTS.get(name)
            if hint:
                return hint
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
            members = t["of"]
            # When a union accepts a callback (e.g. TimerHandler), drop its string form so we don't pass code.
            if any(m["k"] == "callback" for m in members):
                members = [m for m in members if m["k"] != "string"]
            rules += [self.value(m) for m in members if self._producible(m)] or ["null"]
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
            small = "<int min=-10 max=10>" if lo < 0 else "<int min=0 max=10>"
            mid = f"<int min={max(lo, -1000)} max={min(hi, 1000)}>"
            # Small and mid values share most of the probability; the range bounds (which trip the
            # overflow panics) get an explicit ~1% each so they stay rare instead of 1/N of the picks.
            rules = [small, small, small, mid, "0", "1", "-1", (str(lo), 0.01), (str(hi), 0.01)]
            if hi < 9007199254740991:
                rules.append((str(hi + 1), 0.01))
            return rules
        # Huge values get ~1% each: canvas arc()/ellipse() with a 1e300 sweep exhausts memory.
        rules = ["<float min=-1000 max=1000>", "<float min=-1000 max=1000>", "0", "-0", "1.5", "-1.5",
                 ("1e300", 0.01), ("-1e300", 0.01)]
        if name.startswith("unrestricted"):
            rules += ["NaN", "Infinity", "-Infinity"]
        return rules

    def _bounded_number(self, name: str) -> str:
        if name in INTEGER_RANGES:
            lo, hi = INTEGER_RANGES[name]
            return f"<int min={max(lo, -1000)} max={min(hi, 1000)}>"
        return "<float min=-1000 max=1000>"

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
            return "{" + ", ".join(f"{self._key(m['name'])}: {self.named_value(m['name'], m['type'], name)}" for m in selected) + "}"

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

    def _arities(self, args: list[dict], where: str = "") -> list[list[str]] | None:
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
        base = [self.named_value(a["name"], a["type"], where) for a in required]
        arities = [list(base)]
        acc = list(base)
        for a in optional:
            if not self._producible(a["type"]):
                break
            acc = acc + [self.named_value(a["name"], a["type"], where)]
            arities.append(list(acc))
        if variadic and self._producible(variadic["type"]):
            item = self.named_value(variadic["name"], variadic["type"], where)
            arities.append(acc + [item])
            arities.append(acc + [item, item, item])
        return arities[:5]

    # -- interface members --

    def _call(self, interface: str, receiver: str, member: dict, capture: str | None, recv: str | None) -> None:
        where = f"{interface}.{member['name']}"
        arities = self._arities(member["args"], where)
        if arities is None:
            return
        for arity in arities:
            call = f"{_access(receiver, member['name'])}({', '.join(arity)});"
            body = f"<new {capture}> = {call}" if capture else call
            # Domato picks lines uniformly, and attribute reads otherwise outnumber calls, where most bugs are.
            self.lines += [self._line(where, recv, body)] * METHOD_WEIGHT

    def _get_context(self, interface: str, receiver: str, member: dict, recv: str | None) -> None:
        """getContext returns a union, so capture each context id into the concrete type the union offers."""
        offered = set(self._returned_interfaces(member["returns"], "getContext"))
        for cid, types in CONTEXT_IDS.items():
            for typ in types:
                if typ in offered and typ in self.creatable:
                    # A canvas has one context type, and getContext returns null for any other. Reusing canvases
                    # left most WebGL lines with a null receiver, so only a fresh canvas's context is captured.
                    fresh = FRESH_CANVAS[interface]
                    body = f'<new {typ}> = {fresh}.getContext("{cid}");'
                    self.lines.append(self._line(f"{interface}.getContext", None, body))
                    shared = f'{_access(receiver, "getContext")}("{cid}");'
                    self.lines.append(self._line(f"{interface}.getContext", recv, shared))
                    break

    def emit_interface(self, name: str, entry: dict) -> None:
        if self.deny.interface(name) or not self._exposed(name):
            return
        namespace = entry["namespace"]
        if entry["parent"] and entry["parent"] in self.interfaces and not namespace:
            self.extends.append((name, entry["parent"]))

        if not namespace:
            for signature in entry["constructors"]:
                arities = self._arities(signature, f"{name}.constructor")
                if arities is not None:
                    for arity in arities:
                        self.helpers.append(f"<new {name} nonrecursive> = new {name}({', '.join(arity)});")
            for factory, signatures in entry["factories"].items():
                for signature in signatures:
                    arities = self._arities(signature, f"{name}.{factory}")
                    if arities is not None:
                        for arity in arities:
                            self.helpers.append(f"<new {name} nonrecursive> = {factory}({', '.join(arity)});")

        instance = name in self.creatable or namespace
        if namespace:
            receiver, recv = name, None
        elif self.stats:
            receiver = recv = f"<{name} id=r>"
        else:
            receiver, recv = f"<{name}>", f"<{name}>"
        for member in entry["methods"]:
            if self.deny.member(name, member["name"]) or not self._member_exposed(name, member) or not instance:
                continue
            returned = member["returns"]
            if member["name"] == "getContext" and returned["k"] == "union":
                self._get_context(name, receiver, member, recv)
                continue
            self._call(name, receiver, member, self._capture(returned), recv)
        for member in entry["statics"]:
            if self.deny.member(name, member["name"]) or not self._member_exposed(name, member):
                continue
            self._call(name, name, member, self._capture(member["returns"]), None)
        for attribute in entry["attributes"]:
            self._attribute(name, receiver, attribute, instance, recv)
        for kind in ("named", "indexed"):
            if kind in entry["getters"] and instance:
                index = "<idl_attrname>" if kind == "named" else "<int min=0 max=8>"
                captured = self._capture(entry["getters"][kind])
                prefix = f"<new {captured}> = " if captured else ""
                self.lines.append(self._line(f"{name}.[]", recv, f"{prefix}{receiver}[{index}];"))

    def _attribute(self, interface: str, receiver: str, attribute: dict, instance: bool, recv: str | None) -> None:
        if self.deny.member(interface, attribute["name"]):
            return
        if not self._member_exposed(interface, attribute):
            return
        static = attribute.get("static")
        target = interface if static else receiver
        access = _access(target, attribute["name"])
        at = None if static else recv
        where = f"{interface}.{attribute['name']}"
        # Reading an event handler attribute only returns what was stored; those lines were 10% of the grammar.
        if (static or instance) and not attribute["name"].startswith("on"):
            captured = self._capture(attribute["type"])
            prefix = f"<new {captured}> = " if captured else ""
            self.lines.append(self._line(where, at, f"{prefix}{access};"))
        if attribute["readonly"] or self.deny.setter(interface) or not (static or instance):
            return
        if not self._producible(attribute["type"]):
            return
        value = self.named_value(attribute["name"], attribute["type"], where)
        self.lines.append(self._line(f"{where}=", at, f"{access} = {value};"))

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
        lines += [f'<idl_attrname> = "{a}"' for a in self._attr_names()]
        lines += [f'<idl_input_type> = "{t}"' for t in INPUT_TYPES]
        lines += [f'<idl_mime> = "{m}"' for m in MIME_TYPES]
        lines += [f'<idl_command> = "{c}"' for c in COMMANDS]
        lines += [f'<idl_event_iface> = "{e}"' for e in EVENT_IFACES]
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
        lines += [f'<idl_s_pref> = "{p}"' for p in self.model.get("prefs") or ["dom_testbinding_enabled"]]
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

    def _attr_names(self) -> list[str]:
        """Content-attribute names to try: the common ones plus the reflected IDL attributes of elements."""
        names = {"id", "class", "style", "href", "src", "title", "name", "type", "value", "data-x", "hidden"}
        for iface, entry in self.interfaces.items():
            if iface.endswith("Element"):
                names.update(a["name"].lower() for a in entry["attributes"] if a["name"].isalpha())
        return sorted(names)

    def text(self) -> str:
        for name, entry in sorted(self.interfaces.items()):
            self.emit_interface(name, entry)

        lineguard = "!lineguard try { <line> } catch(e) { __c(e); }" if self.stats else "!lineguard try { <line> } catch(e) { }"
        out = [
            f"# Generated by servo_fuzz from Servo WebIDL {self.model['servo']}. Do not edit.",
            "<root root=true> = <line>",
            lineguard,
            f"!include {DOMATO}/rules/common.txt",
            "",
        ]
        out += self._preamble()
        out += [f"<{name}> = {value}" for name, value in self.deny.rules]
        out.append("")
        for sym in sorted(self.value_rules):
            for rule in self.value_rules[sym]:
                if isinstance(rule, tuple):
                    text, p = rule
                    out.append(f"<{sym} p={p}> = {text}")
                else:
                    out.append(f"<{sym}> = {rule}")
        out.append("")
        for child, parent in sorted(set(self.extends)):
            out.append(f"!extends {child} {parent}")
        out += ["", "!begin lines", "<new Window> = window;", "<new Document> = document;"]
        out += self.lines
        out.append("!end lines")
        out += ["", "!begin helperlines"]
        out += self._element_creators()
        out += [f"<new {parent} nonrecursive> = <{child}>;" for parent, child in sorted(self.aliases.items())]
        out += self.helpers
        out += [f"<new {name} nonrecursive> = {value};" for name, value in self.deny.creators if self._exposed(name)]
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


def emit(model: dict, exposed: dict, denylist: Denylist | None = None, stats: bool = False) -> str:
    return Emitter(model, exposed, denylist or Denylist(), stats).text()


def label_set(model: dict, exposed: dict) -> set[str]:
    """Every member label the generator can attempt, for the validity report's denominator."""
    emitter = Emitter(model, exposed, Denylist(), stats=True)
    emitter.text()
    return emitter.labels


# -- Domato driver: load the generated JS grammar and produce testcases --

# Buckets every throw by kind and attributes it to the member that __at() last recorded, then prints one
# `servo-fuzz-stats` line. `signature.py` never matches that line, so classification is unchanged.
STATS_HELPER = """
var __stats = {attempts: {}, throws: {}, members: {}};
function __at(label) { __stats.__cur = label; __stats.__recv = 1; __stats.attempts[label] = (__stats.attempts[label] || 0) + 1; }
function __c(e) {
  var k;
  var name = e && e.name;
  if (name === "TypeError") k = (__stats.__recv == null) ? "null_receiver" : "type_error";
  else if (name === "ReferenceError") k = "reference_error";
  else if (name === "RangeError") k = "range_error";
  else if (typeof DOMException !== "undefined" && e instanceof DOMException) k = "dom:" + name;
  else k = "other:" + (name || typeof e);
  __stats.throws[k] = (__stats.throws[k] || 0) + 1;
  var label = __stats.__cur;
  if (label) { (__stats.members[label] = __stats.members[label] || {})[k] = (__stats.members[label][k] || 0) + 1; }
}
function __report() { try { console.log("servo-fuzz-stats " + JSON.stringify(__stats)); } catch (e) {} }
"""

# IndexedDB hands out its objects asynchronously, and generated lines run synchronously. So open a database as the page
# parses, for the event handlers that run before load, and start the testcase in a later callback, with an active
# transaction and a cursor to use. A quarter of the testcases open it at load instead and start in `upgradeneeded`, where
# the schema can change, and a quarter also run in a worker or load video and audio. `test-wait` holds off servoshell's
# --exit until the testcase has run.
PNG_URL = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAYAAADED76LAAAAEklEQVR4nGP4z8DwHx9mGBkKAMLXf4EvceABAAAAAElFTkSuQmCC"
WAV_URL = "data:audio/wav;base64,UklGRkQDAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YSADAACAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgA=="
MP4_URL = "data:video/mp4;base64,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"
BOOTSTRAP = """
var __db = null, __tx = null, __store = null, __cursor = null, __loaded = false, __done = false, __finished = false;
function __finish() {
  if (__finished) return;
  __finished = true;
  try { document.documentElement.removeAttribute("class"); } catch (e) { }
  if (window.__report) __report();
}
function __go() {
  if (__done) return;
  __done = true;
  var worker = __WORKER__ && __startWorker();
  try { jsfuzzer(); } catch (e) { }
  if (worker) setTimeout(__finish, 3000); else __finish();
}
// Runs the same main block in a dedicated worker, where the interfaces it can use exist and the rest of its lines throw.
function __startWorker() {
  try {
    var parts = ["var window = self, __db = null, __tx = null, __store = null, __cursor = null, __a = {};",
      "var document = {getElementById: function() { return null; }, body: {}};",
      "var runcount = {jsfuzzer: 0, eventhandler1: 0, eventhandler2: 0, eventhandler3: 0, eventhandler4: 0, eventhandler5: 0};"];
    var functions = [GetVariable, SetVariable, freememory, jsfuzzer, eventhandler1, eventhandler2, eventhandler3, eventhandler4,
      eventhandler5, __keep, __webgpu, __prepare, __seed];
    for (var f of functions) parts.push(String(f));
    parts.push("__prepare().then(function() { try { jsfuzzer(); } catch (e) { } postMessage('done'); });");
    var worker = new Worker(URL.createObjectURL(new Blob([parts.join("\\n")])));
    worker.onmessage = __finish;
    worker.onerror = __finish;
    return worker;
  } catch (e) { return null; }
}
function __run() {
  if (!__db || !__loaded) return;
  try {
    __tx = __db.transaction("s", "readwrite");
    __store = __tx.objectStore("s");
    __store.put({v: 1});
    __store.put({v: 2});
    var c = __store.openCursor();
    c.onsuccess = function() { __cursor = c.result; __go(); };
    c.onerror = __go;
  } catch (e) { __go(); }
}
function __open() {
  try {
    var r = indexedDB.open("fuzz", 1);
    r.onupgradeneeded = function() {
      __db = r.result;
      __tx = r.transaction;
      __store = __db.createObjectStore("s", {autoIncrement: true});
      __store.createIndex("i", "v");
      if (__UPGRADE__) __go();
    };
    r.onsuccess = function() { __db = r.result; __run(); };
    r.onerror = function() { __go(); };
    r.onblocked = function() { __go(); };
  } catch (e) { __go(); }
}
// Objects that sit behind a promise or a callback, or only come from one specific setup. Generated lines can't get at
// them; denylist creators and __seed hand these out by interface name.
var __a = {};
function __keep(type, object) { if (object) __a[type] = object; return object; }
function __webgpu(d) {
  __keep("GPUDevice", d);
  __keep("GPUQueue", d.queue);
  __keep("GPUSupportedLimits", d.limits);
  __keep("GPUSupportedFeatures", d.features);
  var b = GPUBufferUsage, t = GPUTextureUsage;
  __keep("GPUBuffer", d.createBuffer({size: 256, usage: b.COPY_DST | b.COPY_SRC | b.STORAGE | b.UNIFORM | b.VERTEX}));
  var texture = __keep("GPUTexture", d.createTexture({size: [64, 64], format: "rgba8unorm",
    usage: t.COPY_DST | t.COPY_SRC | t.RENDER_ATTACHMENT | t.TEXTURE_BINDING}));
  var view = __keep("GPUTextureView", texture.createView());
  var code = "@vertex fn v() -> @builtin(position) vec4f { return vec4f(); } " +
    "@fragment fn f() -> @location(0) vec4f { return vec4f(); } @compute @workgroup_size(1) fn c() { }";
  var module = __keep("GPUShaderModule", d.createShaderModule({code: code}));
  __keep("GPUSampler", d.createSampler());
  __keep("GPUQuerySet", d.createQuerySet({type: "occlusion", count: 4}));
  __keep("GPUComputePipeline", d.createComputePipeline({layout: "auto", compute: {module: module, entryPoint: "c"}}));
  __keep("GPURenderPipeline", d.createRenderPipeline({layout: "auto", vertex: {module: module, entryPoint: "v"},
    fragment: {module: module, entryPoint: "f", targets: [{format: "rgba8unorm"}]}}));
  __keep("GPUCommandEncoder", d.createCommandEncoder());
  __keep("GPUComputePassEncoder", d.createCommandEncoder().beginComputePass());
  __keep("GPURenderPassEncoder", d.createCommandEncoder().beginRenderPass({colorAttachments: [
    {view: view, loadOp: "clear", storeOp: "store"}]}));
  __keep("GPURenderBundleEncoder", d.createRenderBundleEncoder({colorFormats: ["rgba8unorm"]}));
}
function __prepare() {
  var jobs = [];
  function job(make) { try { jobs.push(make()); } catch (e) { } }
  job(function() { return createImageBitmap(new OffscreenCanvas(8, 8)).then(function(b) { __keep("ImageBitmap", b); }); });
  // Elements with loaded content, because drawImage, texImage2D and the like return early on one without. Generated lines
  // use them unaffected, and a media load mustn't hold up the testcase, so they get a short time limit.
  function media(tag, type, url, event) {
    job(function() {
      return new Promise(function(resolve) {
        var element = document.createElement(tag);
        element.addEventListener(event, function() { __keep(type, element); resolve(); });
        element.addEventListener("error", resolve);
        element.src = url;
        setTimeout(resolve, 1000);
      });
    });
  }
  media("img", "HTMLImageElement", "__PNG__", "load");
  if (__MEDIA__) {
    media("video", "HTMLVideoElement", "__MP4__", "canplay");
    media("audio", "HTMLAudioElement", "__WAV__", "canplay");
  }
  job(function() {
    return crypto.subtle.generateKey({name: "AES-GCM", length: 256}, true, ["encrypt", "decrypt", "wrapKey", "unwrapKey"])
      .then(function(k) { __keep("CryptoKey", k); });
  });
  job(function() {
    return navigator.gpu.requestAdapter().then(function(a) {
      __keep("GPUAdapter", a);
      return a.requestDevice();
    }).then(__webgpu);
  });
  job(function() { __keep("GPUCanvasContext", document.createElement("canvas").getContext("webgpu")); });
  job(function() {
    var sheet = new CSSStyleSheet();
    sheet.replaceSync("@keyframes k { from { color: red } } @media all { a { color: red } } " +
      "@font-feature-values f { @styleset { x: 1 } } @property --p { syntax: '*'; inherits: false } " +
      "@font-face { font-family: x } @supports (color: red) { a { color: red } } @layer l { a { color: red } }");
    for (var rule of sheet.cssRules) {
      __keep(rule.constructor.name, rule);
      if (rule.cssRules) for (var inner of rule.cssRules) __keep(inner.constructor.name, inner);
      if (rule.styleset) __keep("CSSFontFeatureValuesMap", rule.styleset);
      if (rule.constructor.name == "CSSFontFaceRule") __keep("CSSFontFaceDescriptors", rule.style);
    }
  });
  job(function() {
    new ReadableStream({start: function(c) { __keep("ReadableStreamDefaultController", c); }});
    new ReadableStream({type: "bytes", start: function(c) { __keep("ReadableByteStreamController", c); }});
    new WritableStream({start: function(c) { __keep("WritableStreamDefaultController", c); }});
    new TransformStream({start: function(c) { __keep("TransformStreamDefaultController", c); }});
  });
  job(function() {
    var gl = __keep("WebGLRenderingContext", document.createElement("canvas").getContext("webgl"));
    __keep("ANGLEInstancedArrays", gl.getExtension("ANGLE_instanced_arrays"));
    __keep("OESVertexArrayObject", gl.getExtension("OES_vertex_array_object"));
  });
  job(function() {
    var observer = new MutationObserver(function() { });
    observer.observe(document, {attributes: true});
    document.documentElement.setAttribute("data-x", "1");
    __keep("MutationRecord", observer.takeRecords()[0]);
    observer.disconnect();
  });
  job(function() { __keep("IDBKeyRange", IDBKeyRange.bound(1, 9)); });
  job(function() { __keep("PerformanceNavigationTiming", performance.getEntriesByType("navigation")[0]); });
  job(function() { return navigator.permissions.query({name: "geolocation"}).then(function(s) { __keep("PermissionStatus", s); }); });
  return Promise.allSettled(jobs);
}
var __prepared = __prepare();
// Generated lines can replace window.onload and body.onload, so neither of those starts the testcase.
window.addEventListener("load", function() {
  __prepared.then(function() {
    __loaded = true;
    if (__UPGRADE__) __open(); else __run();
  });
});
setTimeout(__go, 6000);
if (!__UPGRADE__) __open();
var __seeds = {};
// Domato falls back on the fuzzervars when a variable turns out null. Types whose creators mostly fail get one object
// that works, so that their lines still have a receiver.
function __seed(fuzzervars) {
  function seed(type, make) {
    try {
      if (!__seeds[type]) __seeds[type] = make();
      if (__seeds[type]) SetVariable(fuzzervars, __seeds[type], type);
    } catch (e) { }
  }
  seed("ShadowRoot", function() { return document.createElement("div").attachShadow({mode: "open"}); });
  seed("Range", function() { return document.createRange(); });
  seed("DOMMatrix", function() { return new DOMMatrix(); });
  seed("DOMMatrixReadOnly", function() { return new DOMMatrixReadOnly(); });
  seed("DocumentFragment", function() { return document.createDocumentFragment(); });
  seed("OffscreenCanvas", function() { return new OffscreenCanvas(256, 256); });
  seed("TrustedTypePolicy", function() {
    var same = function(s) { return s; };
    return trustedTypes.createPolicy("seed", {createHTML: same, createScript: same, createScriptURL: same});
  });
  seed("ElementInternals", function() {
    if (!customElements.get("x-seed")) customElements.define("x-seed", class extends HTMLElement { });
    return document.createElement("x-seed").attachInternals();
  });
  for (var type in __a) SetVariable(fuzzervars, __a[type], type);
  if (__db) SetVariable(fuzzervars, __db, "IDBDatabase");
  if (__tx) SetVariable(fuzzervars, __tx, "IDBTransaction");
  if (__store) SetVariable(fuzzervars, __store, "IDBObjectStore");
  if (__cursor) SetVariable(fuzzervars, __cursor, "IDBCursor");
  if (__store) try { SetVariable(fuzzervars, __store.index("i"), "IDBIndex"); } catch (e) { }
}
"""

_drivers: dict[tuple[str, bool], "Driver"] = {}
_lock = threading.Lock()


def _domato():
    if str(DOMATO) not in sys.path:
        sys.path.insert(0, str(DOMATO))
    import generator
    import grammar

    return grammar, generator


class Driver:
    """Loads the JS grammar and Domato's HTML/CSS grammars once, then generates seeded testcases."""

    def __init__(self, build, stats: bool = False):
        grammar, generator = _domato()
        self.generator = generator
        self.stats = stats
        self.model = idl.load_model(Path(build.servo_dir))
        self.servo = self.model["servo"]
        self.harness = _harness_commit()
        # Emitting is cheap (~10 ms) and depends on the denylist, the probe and this module, so build it
        # fresh each time rather than caching it keyed only on the Servo commit.
        text = emit(self.model, probe.exposed(build, self.model), stats=stats)
        self.js = grammar.Grammar()
        if self.js.parse_from_string(text):
            raise RuntimeError("errors parsing the generated grammar")
        self.html = grammar.Grammar()
        self.html.parse_from_file(str(DOMATO / "rules/html.txt"))
        self.css = grammar.Grammar()
        self.css.parse_from_file(str(DOMATO / "rules/css.txt"))
        self.html.add_import("cssgrammar", self.css)
        self.js.add_import("cssgrammar", self.css)
        template = (DOMATO / "template.html").read_text()
        bootstrap = BOOTSTRAP.replace("__PNG__", PNG_URL).replace("__MP4__", MP4_URL).replace("__WAV__", WAV_URL)
        template = template.replace("function freememory()", bootstrap + "\nfunction freememory()", 1)
        template = template.replace("<html>", '<html class="test-wait">', 1).replace(" onload=jsfuzzer()", "", 1)
        self.template = _instrument(template) if stats else template

    def sample(self, seed: int) -> str:
        random.seed(seed)
        template = self.template
        for flag in ("__UPGRADE__", "__WORKER__", "__MEDIA__"):
            template = template.replace(flag, "true" if random.random() < 0.25 else "false")
        body = guard_body_preamble(self.generator.generate_new_sample(template, self.html, self.css, self.js))
        body = body.replace("SetVariable(fuzzervars, window, 'Window');", "__seed(fuzzervars);\nSetVariable(fuzzervars, window, 'Window');")
        # Lifetime bugs need a GC at the right moment. Domato picks most lines for the variables they reuse, so a line in the
        # grammar without any would hardly ever come up.
        lines = []
        for line in body.split("\n"):
            if line.startswith("try { ") and random.random() < GC_PROBABILITY:
                lines.append("try { TestUtils.gc(); } catch(e) { }")
            lines.append(line)
        body = "\n".join(lines)
        header = f"<!-- servo-fuzz webidl seed={seed} servo={self.servo} harness={self.harness} -->\n"
        return header + body


def _instrument(template: str) -> str:
    """Adds the stats helper, which the bootstrap calls after the testcase, to Domato's template."""
    return template.replace("function freememory()", STATS_HELPER + "\nfunction freememory()", 1)


def _harness_commit() -> str:
    return idl.git_head(ROOT)


def generate(count: int, out: Path, build, stats: bool = False, lines: int | None = None) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    with _lock:
        # Keyed on the denylist's mtime, so that a running campaign picks up its edits.
        key = (build.name, stats, DENYLIST.stat().st_mtime_ns)
        driver = _drivers.get(key)
        if driver is None:
            driver = _drivers[key] = Driver(build, stats)
        # Domato reads these module globals (one main block plus five event-handler blocks per testcase).
        driver.generator._N_MAIN_LINES = lines if lines is not None else 1000
        driver.generator._N_EVENTHANDLER_LINES = min(lines, 500) if lines is not None else 500
        files = []
        for i in range(count):
            seed = random.randrange(1 << 63)
            html = driver.sample(seed)
            path = out / f"webidl-{i:05d}.html"
            path.write_text(html)
            files.append(path)
    return files
