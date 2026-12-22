import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from servo_fuzz import webidl
from tests.test_idl import fixture_model, servo_dir

NODE = shutil.which("node") or ("/usr/bin/node" if Path("/usr/bin/node").exists() else None)


def all_exposed(model: dict) -> dict:
    interfaces = {name: True for name in model["interfaces"]}
    for entry in model["interfaces"].values():
        interfaces.update({f: True for f in entry["factories"]})
    members = {}
    for name, entry in model["interfaces"].items():
        for member in entry["methods"] + entry["attributes"] + entry["statics"]:
            if member["pref"]:
                members[f"{name}.{member['name']}"] = True
    return {"interfaces": interfaces, "members": members, "servo": model["servo"]}


@unittest.skipUnless(servo_dir(), "needs a Servo checkout (SERVO_DIR) for its WebIDL parser")
class EmitTest(unittest.TestCase):
    def setUp(self):
        self.model = fixture_model()
        self.text = webidl.emit(self.model, all_exposed(self.model))

    def test_creatable(self):
        emitter = webidl.Emitter(self.model, all_exposed(self.model), webidl.Denylist())
        self.assertIn("Thing", emitter.creatable)  # via the Gadget factory
        self.assertIn("Event", emitter.creatable)  # via its constructor
        self.assertIn("EventTarget", emitter.creatable)

    def test_ancestor_capture_in_fixpoint(self):
        # Concrete (constructor) makes its abstract parent creatable via an alias; the fixpoint then
        # follows the parent's returns, so Widget (no creator of its own) becomes creatable too.
        emitter = webidl.Emitter(self.model, all_exposed(self.model), webidl.Denylist())
        self.assertIn("AbstractParent", emitter.aliases)
        self.assertEqual(emitter.aliases["AbstractParent"], "Concrete")
        self.assertIn("Widget", emitter.creatable)
        self.assertIn("<new AbstractParent nonrecursive> = <Concrete>;", self.text)
        self.assertRegex(self.text, r"<new Widget> = <AbstractParent>\.makeWidget\(")

    def test_webgpu_context_dropped(self):
        # canvas.getContext("webgpu") panics unconditionally, so the context id must not be emitted.
        self.assertNotIn("webgpu", webidl.CONTEXT_IDS)

    def test_integer_bounds_are_rare(self):
        # The range bounds carry an explicit low probability instead of 1/N of the picks.
        self.assertRegex(self.text, r"<idl_num_unsigned_long p=0\.01> = 4294967295")

    def test_huge_doubles_are_rare(self):
        self.assertIn("<idl_num_double p=0.01> = 1e300", self.text)
        self.assertIn("<idl_num_double p=0.01> = -1e300", self.text)

    def test_calls_and_creators(self):
        self.assertIn("!extends Thing EventTarget", self.text)
        self.assertRegex(self.text, r"<new Thing nonrecursive> = Gadget\(")
        self.assertIn("<Thing>.load(", self.text)
        self.assertIn("Thing.create(", self.text)  # static call on the interface object
        self.assertIn("<Thing>.href = ", self.text)  # writable attribute setter
        self.assertNotIn("<Thing>.length = ", self.text)  # readonly attribute

    def test_bounded_and_value_overrides(self):
        emitter = webidl.Emitter(self.model, all_exposed(self.model), webidl.Denylist())
        emitter.deny.bounded.add("Some.member")
        emitter.deny.values["Some.other.arg"] = "<idl_custom>"
        long_type = {"k": "number", "name": "long"}
        self.assertEqual(emitter.named_value("x", long_type, "Some.member"), "<int min=-1000 max=1000>")
        self.assertEqual(emitter.named_value("x", {"k": "number", "name": "double"}, "Some.member"), "<float min=-1000 max=1000>")
        self.assertEqual(emitter.named_value("arg", long_type, "Some.other"), "<idl_custom>")
        self.assertEqual(emitter.named_value("x", long_type, "Some.other"), emitter.value(long_type))

    def test_denylist_applied(self):
        denylist = webidl.Denylist()
        denylist.interfaces.add("Thing")
        text = webidl.emit(self.model, all_exposed(self.model), denylist)
        self.assertNotIn("<Thing>.load(", text)

    def test_valid_pref_names(self):
        self.assertEqual(webidl.NAME_HINTS["pref_name"], "<idl_s_pref>")
        self.assertIn('<idl_s_pref> = "dom_testbinding_enabled"', self.text)

    def test_event_name_only_for_event_members(self):
        # addEventListener's `type` is an event name (member hint); it is no longer a blanket name hint.
        self.assertIn("addEventListener(<idl_event>", self.text)
        self.assertNotIn("type", webidl.NAME_HINTS)

    def test_integers_weighted_small(self):
        # The small-value rule is repeated so most generated integers are small, not range bounds.
        self.assertGreaterEqual(self.text.count("<idl_num_unsigned_long> = <int min=0 max=10>"), 2)

    def test_nullable_return_is_captured(self):
        # Thing.item is `getter Thing? item(...)`; a nullable interface return now yields a variable.
        self.assertIn("<new Thing> = <Thing>[", self.text)

    def test_stats_tracks_receiver(self):
        text = webidl.emit(self.model, all_exposed(self.model), stats=True)
        self.assertIn("__stats.__recv = ", text)

    def test_hyphenated_members_use_brackets(self):
        self.assertEqual(webidl._access("x", "font-family"), 'x["font-family"]')
        self.assertEqual(webidl._access("x", "setProperty"), "x.setProperty")

    @unittest.skipUnless(NODE, "needs node for the syntax check")
    def test_generated_scripts_parse(self):
        grammar, generator = webidl._domato()
        js = grammar.Grammar()
        self.assertEqual(js.parse_from_file(self._grammar_file()), 0)
        html = grammar.Grammar()
        html.parse_from_file(str(webidl.DOMATO / "rules/html.txt"))
        css = grammar.Grammar()
        css.parse_from_file(str(webidl.DOMATO / "rules/css.txt"))
        html.add_import("cssgrammar", css)
        js.add_import("cssgrammar", css)
        template = (webidl.DOMATO / "template.html").read_text()
        import random

        tmp = Path(self._grammar_file()).with_suffix(".check.js")
        for seed in range(10):
            random.seed(seed)
            page = generator.generate_new_sample(template, html, css, js)
            scripts = "\n".join(re.findall(r"<script>(.*?)</script>", page, re.S))
            tmp.write_text(scripts)
            result = subprocess.run([NODE, "--check", str(tmp)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def _grammar_file(self) -> str:
        path = Path(webidl.idl.IDL_DATA) / "test-fixture-grammar.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.text)
        return str(path)


class DenylistTest(unittest.TestCase):
    def test_loads(self):
        denylist = webidl.Denylist()
        self.assertTrue(denylist.interface("ServoTestUtils"))
        self.assertTrue(denylist.member("Window", "close"))
        self.assertTrue(denylist.member("AnyInterface", "setInterval"))
        self.assertTrue(denylist.setter("Location"))
        self.assertTrue(denylist.member("Document", "open"))
        self.assertTrue(denylist.member("Window", "webdriverWindow"))
        self.assertTrue(denylist.member("HTMLFormElement", "submit"))
        self.assertFalse(denylist.member("HTMLDialogElement", "close"))


if __name__ == "__main__":
    unittest.main()
