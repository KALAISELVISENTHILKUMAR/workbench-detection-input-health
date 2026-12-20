import json
import unittest
from lab import run


RULES = {"edge": {"port": {"type": "integer"}, "ip": {"type": "ip", "required": False},
                  "action": {"type": "string", "enum": ["allow", "deny"]}}}

def call(data, **options):
    return run({"text": json.dumps(dict(contracts=RULES, **data)), "files": [], "options": options})


class DataHealth(unittest.TestCase):
    def test_distinguishes_missing_null_and_invalid(self):
        out = call({"records": [{"source":"edge", "port":False, "action":"maybe", "extra":1},
                                {"source":"edge", "port":None, "ip":"2001:db8::2", "action":"allow"},
                                {"source":"edge", "action":"allow"}]})["sources"]["edge"]
        self.assertEqual([out["fields"]["port"][k] for k in ("missing", "null", "invalid")], [1,1,1])
        self.assertTrue(out["fields"]["ip"]["passing"])
        self.assertEqual(out["unexpected_field_counts"], {"extra":1})
        self.assertEqual(out["status"], "review")

    def test_drift_and_source_changes(self):
        out = call({"records": [{"source":"edge", "port":"443", "action":"allow"}, {"source":"new"}],
                    "baseline": [{"source":"edge", "port":443, "action":"allow"}, {"source":"old"}]})
        self.assertEqual(out["drift"], [{"source":"edge","field":"port","metric":"valid_fraction",
                                         "percentage_point_change":-100.0,"direction":"declined"}])
        self.assertEqual(out["source_changes"], [{"source":"new","status":"added"},{"source":"old","status":"missing_now"}])
        self.assertEqual(out["sources"]["new"]["status"], "no_contract")

    def test_threshold_boundary(self):
        out = call({"records": [{"source":"edge", "port":1}, {"source":"edge", "port":False}],
                    "baseline": [{"source":"edge", "port":1}, {"source":"edge", "port":1}]}, drift_percentage_points=50)
        self.assertEqual(out["drift"][0]["percentage_point_change"], -50.0)

    def test_validation(self):
        with self.assertRaisesRegex(ValueError, "source label"):
            call({"records": [{"source":[]}]})
        with self.assertRaisesRegex(ValueError, "finite"):
            run({"text": '{"records": [],"contracts": {"*": {"x":{"type":"number","enum":[1e500]}}}}',
                 "files": [], "options": {}})
