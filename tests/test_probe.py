import json
import re
import unittest

from servo_fuzz import probe
from tests.test_idl import fixture_model, servo_dir


@unittest.skipUnless(servo_dir(), "needs a Servo checkout (SERVO_DIR) for its WebIDL parser")
class ProbeTest(unittest.TestCase):
    def test_page(self):
        model = fixture_model()
        text = probe.page(model)
        names = json.loads(re.search(r"var names = (.*);", text)[1])
        members = json.loads(re.search(r"var members = (.*);", text)[1])
        self.assertIn("Gadget", names)
        self.assertIn("Things", names)
        self.assertNotIn("ThingSetSetlike", names)
        self.assertEqual(members, [["Thing", "extra", False]])

    def test_is_exposed(self):
        model = fixture_model()
        result = {"interfaces": {"Thing": True, "ThingSet": False}, "members": {"Thing.extra": False}}
        thing = model["interfaces"]["Thing"]
        extra = next(a for a in thing["attributes"] if a["name"] == "extra")
        self.assertTrue(probe.is_exposed(result, model, "Thing"))
        self.assertTrue(probe.is_exposed(result, model, "Thing", thing["attributes"][0]))
        self.assertFalse(probe.is_exposed(result, model, "Thing", extra))
        self.assertFalse(probe.is_exposed(result, model, "ThingSet"))
        self.assertTrue(probe.is_exposed(result, model, "ThingSetSetlike"))


if __name__ == "__main__":
    unittest.main()
