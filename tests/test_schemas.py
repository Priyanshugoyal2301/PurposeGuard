"""Validate the published data interfaces without a runner or network."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1] / "schemas"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


class SchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validators = {}
        cls.examples = {}
        for name in ("contract", "event", "report"):
            schema = load(ROOT / f"{name}.schema.json")
            Draft202012Validator.check_schema(schema)
            cls.validators[name] = Draft202012Validator(schema)
            cls.examples[name] = load(ROOT / "examples" / f"{name}.json")

    def test_examples(self):
        for name, example in self.examples.items():
            with self.subTest(name=name):
                self.validators[name].validate(example)

    def test_version_and_unknown_fields(self):
        for name, example in self.examples.items():
            with self.subTest(name=name):
                self.assertFalse(self.validators[name].is_valid(dict(example, schema_version="9.9")))
                self.assertFalse(self.validators[name].is_valid(dict(example, extra="invalid")))

    def test_malformed_contracts(self):
        example = self.examples["contract"]
        validator = self.validators["contract"]
        for delta in (
            {"direct_rules": [], "path_rules": []},
            {"resource_roles": ["fixture_input", "fixture_input"]},
            {"workflow_id": "preview\n"},
            {"expected_event_classes": ["unknown"]},
        ):
            with self.subTest(delta=delta):
                self.assertFalse(validator.is_valid(dict(example, **delta)))
        bad = deepcopy(example)
        del bad["direct_rules"][0]["operation"]
        self.assertFalse(validator.is_valid(bad))

    def test_invalid_events(self):
        example = self.examples["event"]
        validator = self.validators["event"]
        for delta in ({"sequence": -1}, {"elapsed_ns": -5}, {"op": "unknown"}, {"resource_id": "../outside"}):
            with self.subTest(delta=delta):
                self.assertFalse(validator.is_valid(dict(example, **delta)))
        self.assertTrue(validator.is_valid(dict(example, result="failure")))

    def test_reports_cannot_overstate_consistency_or_evidence(self):
        example = self.examples["report"]
        validator = self.validators["report"]
        for delta in (
            {"coverage_gaps": []},
            {"run_health": "complete"},
            {"run_health": "failed"},
        ):
            with self.subTest(delta=delta):
                self.assertFalse(validator.is_valid(dict(example, **delta)))
        for delta in (
            {"event_ids": []},
            {"evidence_kind": "fixture_confirmed"},
            {"evidence_kind": "insufficient"},
            {"event_ids": ["evt-02", "evt-02"]},
            {"verdict": "conforms_on_observed_trace", "event_ids": []},
        ):
            with self.subTest(delta=delta):
                bad = deepcopy(example)
                bad["findings"][0].update(delta)
                self.assertFalse(validator.is_valid(bad))

    def test_inconclusive_does_not_require_an_event(self):
        example = deepcopy(self.examples["report"])
        example["findings"][0].update(
            verdict="inconclusive", evidence_kind="insufficient", event_ids=[]
        )
        self.validators["report"].validate(example)


if __name__ == "__main__":
    unittest.main()
