"""Synthetic metadata header tests; these do not inspect any actual installation."""
from contextlib import redirect_stdout
from email.message import Message
from importlib import metadata
from io import StringIO
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from purposeguard import static_intake as intake


BASE = (
    "attrs>=22.2.0", "jsonschema-specifications>=2023.03.6",
    "referencing>=0.28.4", "rpds-py>=0.25.0",
)


def _metadata(requirements=BASE):
    headers = Message()
    headers["Name"] = "jsonschema"
    headers["Version"] = "4.26.0"
    headers["Summary"] = "An implementation of JSON Schema validation for Python"
    headers["Author-email"] = "Private metadata <fixture@example.invalid>"
    headers["Project-URL"] = "Repository, https://example.invalid/private"
    headers.set_payload("private description body")
    for item in requirements:
        headers["Requires-Dist"] = item
    return headers


class StaticIntakeTests(unittest.TestCase):
    def check_headers(self, headers):
        with patch.object(metadata, "distribution", return_value=SimpleNamespace(metadata=headers)) as lookup:
            result = intake.inspect_installed()
            lookup.assert_called_once_with("jsonschema")
        text = json.dumps(result)
        for secret in ("fixture@example.invalid", "example.invalid/private", "private description body"):
            self.assertNotIn(secret, text)
        self.assertIsNone(result["contract"])
        self.assertIs(result["review_required"], True)
        return result

    def test_fixed_metadata_proposes_review_only_and_ignores_extras(self):
        fields = _metadata((" attrs\t>= 22.2.0 ", *BASE[1:],
                           "idna; extra == 'format'",
                           'rfc3987-syntax>=1.1.0; (python_full_version >= "3.10") and extra == "format"',
                           'uri-template; extra == "format-nongpl"'))
        fields.replace_header("Summary", "  An implementation of JSON Schema\tvalidation for Python  ")
        result = self.check_headers(fields)
        self.assertEqual(result["status"], "candidate_for_review")
        self.assertEqual(result["declared_metadata"], {
            "name": "jsonschema", "version": "4.26.0",
            "summary": "An implementation of JSON Schema validation for Python",
            "base_requires_dist": list(BASE),
        })
        self.assertEqual(result["candidate"], {
            "task": "validate a supplied JSON instance against a supplied schema",
            "permissions": {"read": "unknown", "write": "unknown", "network": "unknown"},
        })

    def test_required_fields_are_exact_and_unique(self):
        for field, value in (("Name", "other"), ("Version", "4.26.1"), ("Summary", "changed claim"),
                             ("Summary", None), ("Version", "4.26.0\nprivate")):
            with self.subTest(field=field):
                headers = _metadata()
                if value is None:
                    del headers[field]
                else:
                    headers.replace_header(field, value)
                result = self.check_headers(headers)
                self.assertEqual(result["status"], "unavailable")
                self.assertIsNone(result["candidate"])
                self.assertIsNone(result["declared_metadata"])
        duplicated = _metadata()
        duplicated["Name"] = "jsonschema"
        self.assertEqual(self.check_headers(duplicated)["status"], "unavailable")

    def test_changed_duplicate_and_conditional_base_fields_are_unavailable(self):
        for requirements in (
            BASE[:-1], BASE + (BASE[0],), BASE + ("other>=1.0",),
            ("attrs>=22.2.1",) + BASE[1:],
            ("attr s>=22.2.0",) + BASE[1:],
            BASE + ('other>=1.0; python_version >= "3.10"',),
            BASE + ('other; extra == "format" or python_version >= "3.10"',),
            BASE + ('!not-a-requirement!; extra == "format"',),
        ):
            with self.subTest(requirements=requirements):
                result = self.check_headers(_metadata(requirements))
                self.assertEqual(result["status"], "unavailable")
                self.assertIsNone(result["candidate"])

    def test_absence_and_private_metadata_errors_are_generic(self):
        for error in (metadata.PackageNotFoundError("private error"), OSError("private error"),
                      ValueError("private error")):
            with self.subTest(error=type(error).__name__), patch.object(
                metadata, "distribution", side_effect=error
            ):
                result = intake.inspect_installed()
                self.assertEqual(result["status"], "unavailable")
                self.assertIsNone(result["candidate"])
                self.assertNotIn("private error", json.dumps(result))

    def test_cli_rejects_arguments_without_lookup_and_does_not_echo(self):
        output = StringIO()
        with patch.object(metadata, "distribution") as lookup, redirect_stdout(output):
            self.assertEqual(intake.main(["private-user-input"]), 2)
            lookup.assert_not_called()
        self.assertNotIn("private-user-input", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["status"], "unavailable")
        output = StringIO()
        with patch.object(metadata, "distribution", return_value=SimpleNamespace(metadata=_metadata())), redirect_stdout(output):
            self.assertEqual(intake.main([]), 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "candidate_for_review")
