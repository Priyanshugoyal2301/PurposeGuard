"""Version-bound evidence reuse tests with synthetic, declared identities only."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purposeguard.assessment_identity import MAX_MANIFEST_BYTES, compare


def _dep(name, version, digit):
    return dict(name=name, version=version, artifact_sha256=digit * 64)


def _identity():
    return {
        "schema_version": "1.0",
        "component": _dep("catalog-tools", "1.0.0", "1"),
        "dependencies_complete": True,
        "dependencies": [_dep("table-reader", "2.0.0", "2"), _dep("text-tools", "3.0.0", "3")],
        "contract": {"id": "catalog-read", "version": "1.0.0", "sha256": "4" * 64},
        "workflow": {"id": "preview", "definition_sha256": "5" * 64},
        "environment_sha256": "6" * 64,
        "evaluator": {"version": "1.0.0", "build_sha256": "7" * 64},
    }


class IdentityTests(unittest.TestCase):
    def test_exact_match_and_reordered_dependencies(self):
        prior, current = _identity(), _identity()
        current["dependencies"].reverse()
        report = compare(prior, current)
        self.assertEqual(report["status"], "applicable_to_exact_scope")
        self.assertTrue(report["prior_evidence_applicable"])
        self.assertEqual(report["changed_fields"], [])
        self.assertIn("neither source authentication nor a security verdict", report["limitation"])
        self.assertEqual(current["dependencies"][0]["name"], "text-tools")

    def test_each_bound_identity_change_requires_fresh_assessment(self):
        cases = [
            ("component", "name", "other-tools"),
            ("component", "version", "1.0.1"),
            ("component", "artifact_sha256", "a" * 64),
            ("contract", "id", "catalog-export"),
            ("contract", "version", "2.0.0"),
            ("contract", "sha256", "b" * 64),
            ("workflow", "id", "export"),
            ("workflow", "definition_sha256", "c" * 64),
            (None, "environment_sha256", "d" * 64),
            ("evaluator", "version", "1.1.0"),
            ("evaluator", "build_sha256", "e" * 64),
        ]
        for group, key, new in cases:
            field = f"{group}.{key}" if group else key
            with self.subTest(field=field):
                prior, current = _identity(), _identity()
                target = current[group] if group else current
                target[key] = new
                result = compare(prior, current)
                self.assertFalse(result["prior_evidence_applicable"])
                self.assertEqual(result["status"], "reassessment_required")
                self.assertEqual(result["reason"], "scope_changed")
                self.assertEqual(result["changed_fields"], [field])
                self.assertNotIn(new, json.dumps(result))

    def test_dependency_closure_add_remove_and_update(self):
        original_deps = _identity()["dependencies"]
        distinct = [
            original_deps + [_dep("extra-dep", "1.0", "f")],
            original_deps[:1],
            [_dep("table-reader", "2.0.1", "2"), original_deps[1]],
            [_dep("table-reader", "2.0.0", "f"), original_deps[1]],
        ]
        for rows in distinct:
            with self.subTest(size=len(rows)):
                current = _identity()
                current["dependencies"] = rows
                result = compare(_identity(), current)
                self.assertEqual(result["changed_fields"], ["dependencies"])
                self.assertFalse(result["prior_evidence_applicable"])
        empty = _identity()
        empty["dependencies"] = []
        self.assertTrue(compare(empty, empty)["prior_evidence_applicable"])

    def test_unknown_incomplete_or_ambiguous_input_fails_closed(self):
        base = _identity()
        missing = deepcopy(base)
        del missing["environment_sha256"]
        ambiguous = deepcopy(base)
        ambiguous["dependencies"].append(_dep("table-reader", "4.0", "8"))
        values = [
            None, [], missing, ambiguous,
            dict(base, dependencies_complete=False),
            dict(base, dependencies_complete=1),
            dict(base, dependencies=[_dep("table_reader", "2.0", "1")]),
            dict(base, dependencies=[_dep(f"dep-{i}", "1", "0") for i in range(65)]),
            dict(base, schema_version="2.0"),
            dict(base, environment_sha256="A" * 64),
            dict(base, environment_sha256="a" * 63),
            dict(base, unexpected="private-unexpected-format"),
            dict(base, evaluator=dict(base["evaluator"], extra="x")),
            dict(base, workflow=dict(id="x" * 97, definition_sha256="0" * 64)),
        ]
        for bad in values:
            for prior, current in ((base, bad), (bad, base)):
                result = compare(prior, current)
                self.assertEqual(result["status"], "reassessment_required")
                self.assertEqual(result["reason"], "invalid_manifest")
                self.assertEqual(result["changed_fields"], [])
                self.assertFalse(result["prior_evidence_applicable"])

    def test_actual_cli_exit_codes_and_redacted_invalid_inputs(self):
        command = [sys.executable, "-B", "-m", "purposeguard.assessment_identity"]
        with tempfile.TemporaryDirectory() as tmp:
            prior = Path(tmp) / "prior.json"
            candidate = Path(tmp) / "private-candidate-name.json"
            prior.write_text(json.dumps(_identity()), encoding="utf-8")
            changed = _identity()
            changed["contract"]["sha256"] = "a" * 64
            cases = [
                (json.dumps(_identity()), 0, "scope_match"),
                (json.dumps(changed), 1, "scope_changed"),
                (json.dumps(_identity()).replace('"schema_version": "1.0",',
                                                '"schema_version": "1.0", "schema_version": "1.0",', 1),
                 2, "invalid_manifest"),
                ('{"private-candidate-value":NaN}', 2, "invalid_manifest"),
                (" " * (MAX_MANIFEST_BYTES + 1), 2, "invalid_manifest"),
                (None, 2, "invalid_manifest"),
            ]
            for data, exit_code, reason in cases:
                with self.subTest(reason=reason, size=len(data) if data else 0):
                    if data is None:
                        candidate.unlink()
                    else:
                        candidate.write_text(data, encoding="utf-8")
                    result = subprocess.run(command + ["--prior", str(prior), "--candidate", str(candidate)],
                                            capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, exit_code)
                    self.assertEqual(json.loads(result.stdout)["reason"], reason)
                    self.assertNotIn("private-candidate", result.stdout + result.stderr)
                    self.assertFalse(result.stderr)
