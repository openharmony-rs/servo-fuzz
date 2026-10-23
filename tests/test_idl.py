import os
import unittest
from functools import cache
from pathlib import Path

from servo_fuzz import builds, idl

FIXTURES = Path(__file__).resolve().parent / "fixtures"

CREATE_RS = """
fn create_svg_element(name: QualName) -> DomRoot<Element> {
    match name.local {
        local_name!("a") => make!(SVGAElement),
        local_name!("svg") => make!(SVGSVGElement),
        _ => make!(SVGElement),
    }
}

fn create_html_element(name: QualName) -> DomRoot<Element> {
    local_name!("ignored") => make!(Nothing),
}

pub(crate) fn create_native_html_element(name: QualName) -> DomRoot<Element> {
    match name.local {
        local_name!("a") => make!(HTMLAnchorElement),
        local_name!("h1") => make!(HTMLHeadingElement, HeadingLevel::Heading1),
        _ => make!(HTMLUnknownElement),
    }
}

pub(crate) fn create_element() {}
"""


@cache
def servo_dir() -> Path | None:
    """A Servo checkout for its WebIDL parser: $SERVO_DIR, or the target build's checkout in builds.toml."""
    candidates = [os.environ.get("SERVO_DIR", "")]
    try:
        candidates += [b.servo_dir for b in builds.load().values()]
    except SystemExit:
        pass
    for candidate in candidates:
        if candidate and (Path(candidate) / "components/script_bindings/third_party/WebIDL/parser/WebIDL.py").exists():
            return Path(candidate)
    return None


@cache
def fixture_model() -> dict:
    return idl.build_model(servo_dir(), [FIXTURES / "fixture.webidl"])


@unittest.skipUnless(servo_dir(), "needs a Servo checkout (SERVO_DIR) for its WebIDL parser")
class ModelTest(unittest.TestCase):
    def setUp(self):
        self.model = fixture_model()
        self.thing = self.model["interfaces"]["Thing"]

    def test_exposure(self):
        self.assertIn("Window", self.model["interfaces"])
        self.assertNotIn("WorkerThing", self.model["interfaces"])
        self.assertNotIn("workerOnly", [m["name"] for m in self.thing["methods"]])

    def test_interface(self):
        self.assertEqual(self.thing["parent"], "EventTarget")
        self.assertEqual(self.thing["constructors"], [])
        self.assertEqual(self.model["interfaces"]["EventTarget"]["constructors"], [[]])
        self.assertEqual(list(self.thing["factories"]), ["Gadget"])
        self.assertEqual(self.thing["factories"]["Gadget"][0][0]["name"], "width")
        self.assertEqual(self.thing["constants"], {"BIG": 2})
        self.assertTrue(self.thing["stringifier"])
        self.assertEqual(self.model["interfaces"]["ThingSet"]["pref"], "dom_things_enabled")

    def test_members(self):
        methods = [m["name"] for m in self.thing["methods"]]
        self.assertEqual(methods, ["load", "item", "overloaded", "overloaded"])
        self.assertEqual([s["name"] for s in self.thing["statics"]], ["create"])
        attributes = {a["name"]: a for a in self.thing["attributes"]}
        self.assertTrue(attributes["ready"]["static"])
        self.assertEqual(attributes["extra"]["pref"], "dom_thing_extra")
        window = {a["name"]: a for a in self.model["interfaces"]["Window"]["attributes"]}
        self.assertEqual(window["thing"]["forwards"], "href")
        things = self.model["interfaces"]["Things"]
        self.assertTrue(things["namespace"])
        self.assertEqual([s["name"] for s in things["statics"]], ["make"])
        self.assertTrue(things["attributes"][0]["static"])

    def test_special_operations(self):
        self.assertEqual(self.thing["getters"]["indexed"], {"k": "interface", "name": "Thing", "nullable": True})
        self.assertEqual(self.thing["getters"]["named"], {"k": "string", "name": "DOMString"})
        self.assertEqual(self.thing["setters"], {"named": {"k": "string", "name": "DOMString"}})
        self.assertEqual(self.model["interfaces"]["ThingList"]["getters"]["indexed"]["name"], "Thing")

    def test_types(self):
        load = self.thing["methods"][0]
        self.assertEqual(load["returns"], {"k": "promise", "of": {"k": "interface", "name": "Thing"}})
        args = {a["name"]: a for a in load["args"]}
        self.assertEqual(args["count"]["type"], {"k": "number", "name": "unsigned long", "enforce": True})
        self.assertEqual(args["callback"]["type"], {"k": "callback", "name": "ThingCallback"})
        self.assertTrue(args["more"]["variadic"])
        extra = next(a for a in self.thing["attributes"] if a["name"] == "extra")
        self.assertEqual(
            extra["type"],
            {"k": "union", "of": [{"k": "interface", "name": "Thing"}, {"k": "string", "name": "ByteString"}], "nullable": True},
        )
        overload = self.thing["methods"][3]
        self.assertEqual(overload["args"][1]["type"], {"k": "buffer", "name": "Float32Array"})
        create = self.thing["statics"][0]
        self.assertEqual(create["args"][0]["type"], {"k": "string", "name": "USVString"})

    def test_dictionaries(self):
        members = {m["name"]: m for m in self.model["dictionaries"]["ThingInit"]}
        self.assertEqual(list(members), ["mode", "sizes", "weights", "bubbles"])
        self.assertTrue(members["mode"]["required"])
        self.assertEqual(members["mode"]["type"], {"k": "enum", "name": "ThingMode", "values": ["fast", "slow"]})
        self.assertEqual(members["sizes"]["type"], {"k": "sequence", "of": {"k": "number", "name": "long"}})
        self.assertEqual(members["weights"]["type"], {"k": "record", "of": {"k": "number", "name": "double"}})

    def test_callbacks(self):
        callbacks = self.model["callbacks"]
        self.assertEqual(callbacks["ThingCallback"]["returns"], {"k": "boolean"})
        self.assertEqual([a["name"] for a in callbacks["ThingCallback"]["args"]], ["thing", "index"])
        self.assertFalse(callbacks["ThingCallback"]["interface"])
        self.assertTrue(callbacks["EventListener"]["interface"])
        self.assertEqual(callbacks["EventListener"]["method"], "handleEvent")
        handler = next(a for a in self.model["interfaces"]["Window"]["attributes"] if a["name"] == "onfoo")
        self.assertEqual(handler["type"], {"k": "callback", "name": "EventHandlerNonNull", "nullable": True})

    def test_iterables(self):
        interfaces = self.model["interfaces"]
        self.assertEqual(interfaces["ThingSet"]["iterable"]["type"], "setlike")
        self.assertFalse(interfaces["ThingSet"]["iterable"]["readonly"])
        self.assertEqual(
            [m["name"] for m in interfaces["ThingSet"]["methods"]],
            ["entries", "keys", "values", "forEach", "has", "clear", "delete", "add"],
        )
        self.assertEqual(interfaces["ThingMap"]["iterable"]["key"], {"k": "string", "name": "DOMString"})
        self.assertNotIn("set", [m["name"] for m in interfaces["ThingMap"]["methods"]])
        self.assertEqual(interfaces["ThingList"]["iterable"]["value"], {"k": "interface", "name": "Thing"})
        self.assertIn("forEach", [m["name"] for m in interfaces["ThingMap"]["methods"]])
        self.assertTrue(next(m for m in interfaces["ThingMap"]["methods"] if m["name"] == "forEach")["generated"])

    def test_events(self):
        self.assertEqual(self.model["events"], ["bar", "error", "foo"])

    def test_servo_model(self):
        model = idl.build_model(servo_dir())
        counts = idl.summary(model)
        self.assertGreater(counts["interfaces"], 500)
        self.assertEqual(model["interfaces"]["HTMLImageElement"]["factories"].keys(), {"Image"})
        self.assertEqual(model["tags"]["html"]["div"], "HTMLDivElement")
        self.assertIn("click", model["events"])
        self.assertIn("NodeFilter", model["callbacks"])
        self.assertFalse(any(t.get("unknown") for t in _types(model)))


def _types(model: dict):
    def walk(t):
        yield t
        of = t.get("of")
        for inner in [of] if isinstance(of, dict) else of or []:
            yield from walk(inner)

    for entry in model["interfaces"].values():
        for member in entry["methods"] + entry["statics"]:
            for argument in member["args"]:
                yield from walk(argument["type"])
            yield from walk(member["returns"])
        for attribute in entry["attributes"]:
            yield from walk(attribute["type"])


PREFS_RS = """
pub struct Preferences {
    pub fonts_default: String,
    /// doc comment
    pub dom_testbinding_enabled: bool,
    // line comment
    pub layout_threads: i64,
}

pub fn get() -> Preferences { unimplemented!() }
"""


class TagsTest(unittest.TestCase):
    def test_parse_tags(self):
        tags = idl.parse_tags(CREATE_RS)
        self.assertEqual(tags["svg"], {"a": "SVGAElement", "svg": "SVGSVGElement"})
        self.assertEqual(tags["html"], {"a": "HTMLAnchorElement", "h1": "HTMLHeadingElement"})

    def test_parse_prefs(self):
        self.assertEqual(
            idl.parse_prefs(PREFS_RS),
            ["dom_testbinding_enabled", "fonts_default", "layout_threads"],
        )
        self.assertEqual(idl.parse_prefs("no struct here"), [])


if __name__ == "__main__":
    unittest.main()
