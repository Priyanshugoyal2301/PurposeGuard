"""Render one selected-file assessment and its already-produced supplied replay offline."""
from html import escape
import re
import sys

from purposeguard.assessment_identity import DIGEST, MAX_DEPENDENCIES, NAME, _Parser
from purposeguard.assessment_record import _assessment_details, _selectors
from purposeguard.cli_options import StoreOnce
from purposeguard.evidence_receipt import FIXED, VERDICTS, _canonical, _digest
from purposeguard.identity_files import _FIELDS
from purposeguard.replay import IDENTIFIER, MAX_EVIDENCE, InputError
from purposeguard.source_kit import _path, _write_new


_FLAGS = ("source_authenticated", "dependency_completeness_verified", "runtime_binding_verified", "safety_certified")
_REQUIRED_FIELDS = frozenset(_FIELDS.values())
_DEP_FIELD = re.compile(rf"dependencies\.{NAME.pattern}\.artifact_sha256")
_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_DIRECT = re.compile(rf"Direct rule for (file_read|file_write) on role ({IDENTIFIER.pattern})\.")
_HEALTH = {
    "complete": "Complete within declared capture scope",
    "partial": "Partial capture",
    "failed": "Failed recording",
}
_LABELS = {
    "violation": "Violation",
    "inconclusive": "Inconclusive",
    "conforms_on_observed_trace": "Conforms on observed trace",
}
_KIND = {
    "observed": "Observed evidence",
    "possible_dependency": "Possible dependency",
    "insufficient": "Insufficient evidence",
}
_DIRECT_LIMITS = {
    "violation": "The denied event was directly observed; this does not establish content flow.",
    "conforms_on_observed_trace": "This finding is limited to the named rule and supplied observations.",
    "inconclusive": "Run coverage or supporting observations are insufficient for this rule.",
}
_CAPPED = " Only the first supporting event IDs are shown."
_GAP = "Manifest declares incomplete observation coverage."
_CLASSES = {"file_read", "file_write"}
_MISSING = {f"Unobserved event class: {op}.": op for op in _CLASSES}
_MAX_KIND_RULES = 128
_MAX_RULES = 2 * _MAX_KIND_RULES
_MAX_HTML = 6 * 1024 * 1024


def _require(ok):
    if not ok:
        raise InputError("invalid assessment report")


def _keys(obj, *keys):
    _require(type(obj) is dict and len(obj) == len(keys)
             and all(type(k) is str for k in obj) and obj.keys() == set(keys))


def _text(value, pattern, limit):
    return type(value) is str and 0 < len(value) <= limit and pattern.fullmatch(value) is not None


def _choice(value, choices):
    return type(value) is str and value in choices


def _constant(value, expected):
    return type(value) is type(expected) and value == expected


def _fields(fields):
    return (type(fields) is list and len(fields) <= len(_REQUIRED_FIELDS) + MAX_DEPENDENCIES
            and all(type(field) is str and len(field) <= 96 and
                    (field in _REQUIRED_FIELDS or _text(field, _DEP_FIELD, 96)) for field in fields)
            and fields == sorted(set(fields)))


def _identity(check):
    _keys(check, "identity_file_check_version", "scope", "status", "identity_sha256",
          "checked_fields", "mismatched_fields", *_FLAGS)
    _require(_constant(check["identity_file_check_version"], "1.0")
             and _constant(check["scope"], "selected_file_hashes_only")
             and _choice(check["status"], ("match", "mismatch"))
             and _text(check["identity_sha256"], DIGEST, 64)
             and all(check[k] is False for k in _FLAGS))
    checked, mismatched = check["checked_fields"], check["mismatched_fields"]
    _require(_fields(checked) and _fields(mismatched)
             and _REQUIRED_FIELDS <= set(checked) and set(mismatched) <= set(checked)
             and (check["status"] == "match") == (not mismatched))
    return check["status"] == "match"


def _receipt(receipt):
    _keys(receipt, *FIXED, "inputs_sha256", "report_sha256", "run_health", "verdict_counts")
    _require(all(_constant(receipt[k], v) for k, v in FIXED.items())
             and _text(receipt["report_sha256"], DIGEST, 64)
             and _choice(receipt["run_health"], _HEALTH))
    inputs, counts = receipt["inputs_sha256"], receipt["verdict_counts"]
    _keys(inputs, "contract", "manifest", "trace")
    _keys(counts, *VERDICTS)
    _require(all(_text(value, DIGEST, 64) for value in inputs.values())
             and all(type(n) is int and 0 <= n <= _MAX_RULES for n in counts.values())
             and 1 <= sum(counts.values()) <= _MAX_RULES)


def _coverage(report):
    health, gaps = report["run_health"], report["coverage_gaps"]
    _require(_choice(health, _HEALTH) and type(gaps) is list and len(gaps) <= 3
             and all(type(gap) is str and len(gap) <= 64 for gap in gaps))
    if health == "complete":
        _require(not gaps)
        return set()
    _require(bool(gaps) and gaps[0] == _GAP and gaps[1:] == sorted(set(gaps[1:]))
             and all(gap in _MISSING for gap in gaps[1:]))
    return {_MISSING[gap] for gap in gaps[1:]}


def _finding(finding, previous, health, missing):
    _keys(finding, "rule_id", "verdict", "evidence_kind", "event_ids", "scope", "limitation")
    rule, verdict, kind, ids = (finding[k] for k in ("rule_id", "verdict", "evidence_kind", "event_ids"))
    _require(_text(rule, IDENTIFIER, 96) and rule > previous and _choice(verdict, _LABELS)
             and _choice(kind, _KIND) and type(ids) is list and len(ids) <= MAX_EVIDENCE
             and all(_text(event, IDENTIFIER, 96) for event in ids) and len(set(ids)) == len(ids))
    _require((verdict == "inconclusive") == (kind == "insufficient") == (not ids)
             and (health != "failed" or verdict == "inconclusive")
             and (health == "complete" or verdict != "conforms_on_observed_trace"))
    scope, limitation = finding["scope"], finding["limitation"]
    _require(type(scope) is str and 0 < len(scope) <= 160
             and type(limitation) is str and 0 < len(limitation) <= 256)
    direct = _DIRECT.fullmatch(scope)
    if direct:
        expected = _DIRECT_LIMITS[verdict]
        _require(kind in ("observed", "insufficient") and (not ids or direct[1] not in missing)
                 and (limitation == expected or
                      (len(ids) == MAX_EVIDENCE and limitation == expected + _CAPPED)))
    elif scope == "Declared possible dependency.":
        _require(kind == "possible_dependency" and len(ids) == 2 and not missing
                 and limitation == "Same-actor ordered observations do not establish actual content transfer.")
    else:
        _require(scope == "Path rule." and verdict == "inconclusive"
                 and limitation == "Insufficient observations for this possible dependency rule.")
    return rule, verdict, direct.groups() if direct else None


def _report(report, receipt):
    _keys(report, "schema_version", "run_id", "contract_id", "contract_version", "workflow_id",
          "run_health", "coverage_gaps", "findings")
    _require(_constant(report["schema_version"], "1.0")
             and all(_text(report[k], IDENTIFIER, 96) for k in ("run_id", "contract_id", "workflow_id"))
             and _text(report["contract_version"], _VERSION, 32))
    missing = _coverage(report)
    rows = report["findings"]
    _require(type(rows) is list and 1 <= len(rows) <= _MAX_RULES)
    counts, previous = dict.fromkeys(VERDICTS, 0), ""
    direct_count = path_count = 0
    operations, direct_roles = {}, {}
    for finding in rows:
        previous, verdict, scope = _finding(finding, previous, report["run_health"], missing)
        counts[verdict] += 1
        ids = finding["event_ids"]
        if scope is not None:
            direct_count += 1
            _require(direct_count <= _MAX_KIND_RULES)
            operation, role = scope
            for event in ids:
                _require(operations.setdefault(event, operation) == operation
                         and direct_roles.setdefault(event, role) == role)
        else:
            path_count += 1
            _require(path_count <= _MAX_KIND_RULES)
            # For a definitive possible path the generated report identifies
            # an ordered read/write pair, but no role, actor or result fields.
            for event, operation in zip(ids, ("file_read", "file_write")):
                _require(operations.setdefault(event, operation) == operation)
    _require(receipt["run_health"] == report["run_health"] and receipt["verdict_counts"] == counts
             and receipt["report_sha256"] == _digest(_canonical(report)))


def _validate(record, report):
    _keys(record, "assessment_record_version", "scope", "status", "identity_file_check",
          "replay_receipt", *_FLAGS)
    _require(_constant(record["assessment_record_version"], "1.0")
             and _constant(record["scope"], "selected_identity_and_recorded_replay")
             and _choice(record["status"], ("identity_mismatch", "recorded_only"))
             and all(record[k] is False for k in _FLAGS))
    matched = _identity(record["identity_file_check"])
    receipt = record["replay_receipt"]
    _require(matched == (record["status"] == "recorded_only"))
    if not matched:
        _require(receipt is None and report is None)
    else:
        _receipt(receipt)
        _report(report, receipt)
    return matched


_HEAD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>PurposeGuard | Assessment review</title><style>
*{box-sizing:border-box}body{margin:0;background:#f4f7f8;color:#172c34;font:1rem/1.55 system-ui,sans-serif}
main{max-width:70rem;margin:auto;padding:clamp(1rem,4vw,3rem);overflow-wrap:anywhere}
h1,h2,h3{line-height:1.2;margin:0 0 .55rem}h1{font-size:clamp(2rem,5vw,3rem);letter-spacing:-.025em}
p{margin:.45rem 0}.hero{background:#12383d;color:white;border-radius:.8rem;padding:clamp(1rem,4vw,2rem)}
.kicker{font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#c4efdd;font-size:.85rem}
nav{display:flex;flex-wrap:wrap;gap:.6rem 1.2rem;padding:1rem 0}a{color:#16516d;text-underline-offset:.18em}
a:focus-visible,section:focus-visible,summary:focus-visible{outline:3px solid #005b75;outline-offset:3px}
section:target{outline:2px solid #236471;outline-offset:.25rem}
section{margin:1.3rem 0}article,.box{border:1px solid #9dabb0;background:white;border-radius:.6rem;padding:1rem;margin:.75rem 0}
.grid{display:grid;gap:.6rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr))}
.grid>*{min-width:0}.badge{display:inline-block;border:1px solid #879b9a;border-radius:.4rem;padding:.15rem .45rem;font-weight:650}
.bad{background:#fff0dd;color:#753c10;border-color:#b68130}.ok{background:#eaf4ef;color:#174a39}.neutral{background:#eef0f2;color:#314b55}
ul{padding-inline-start:1.25rem}li{margin:.35rem 0}dl{margin:.7rem 0}dt{font-weight:650}dd{margin:0 0 .65rem}
code{font:.91em ui-monospace,monospace;overflow-wrap:anywhere}footer{border-top:1px solid #adbcc1;padding-top:1rem}
</style></head><body><main id="start">"""


def _pair(label, value):
    return f"<dt>{label}</dt><dd><code>{escape(value)}</code></dd>"


def _identity_html(check):
    bad = set(check["mismatched_fields"])
    rows = "".join(
        f'<li><code>{escape(field)}</code> — <strong class="badge {"bad" if field in bad else "ok"}">'
        + ("Hash differs" if field in bad else "Hash matches") + "</strong></li>"
        for field in check["checked_fields"])
    return ('<section id="identity" tabindex="-1"><h2>Selected file identity</h2><div class="box">'
            f'<p>{len(bad)} of {len(check["checked_fields"])} selected field hashes differ.</p>'
            '<p>Checks the explicitly selected bytes against the declaration, not installed dependency closure '
            'or the files used by the recording.</p><ul>' + rows + '</ul></div></section>')


def _finding_html(finding):
    verdict, kind = finding["verdict"], finding["evidence_kind"]
    style = "bad" if verdict == "violation" else "neutral" if verdict == "inconclusive" else "ok"
    ids = ", ".join(f"<code>{escape(event)}</code>" for event in finding["event_ids"]) or "None"
    return (f'<article><h3>Rule <code>{escape(finding["rule_id"])}</code></h3>'
            f'<p><strong class="badge {style}">{_LABELS[verdict]}</strong></p>'
            f'<p><strong>Scope:</strong> {escape(finding["scope"])}</p>'
            f'<p><strong>Evidence kind:</strong> {_KIND[kind]}</p>'
            f'<p><strong>Local event IDs:</strong> {ids}</p>'
            f'<p><strong>Limitation:</strong> {escape(finding["limitation"])}</p></article>')


def _replay_html(report, receipt):
    details = "".join(_pair(label, report[key]) for key, label in (
        ("run_id", "Recorded run"), ("workflow_id", "Workflow"), ("contract_id", "Contract"),
        ("contract_version", "Contract version")))
    gaps = ("<ul>" + "".join(f"<li>{escape(gap)}</li>" for gap in report["coverage_gaps"]) + "</ul>"
            if report["coverage_gaps"] else "<p>No coverage gaps recorded within the declared scope.</p>")
    cards = "".join(f'<div class="box"><strong>{_LABELS[verdict]}: {receipt["verdict_counts"][verdict]}</strong></div>'
                    for verdict in ("violation", "inconclusive", "conforms_on_observed_trace"))
    findings = "".join(_finding_html(finding) for finding in report["findings"])
    return ('<section id="coverage" tabindex="-1"><h2>Recorded run and coverage</h2><div class="box">'
            f'<dl>{details}</dl><p><strong>{_HEALTH[report["run_health"]]}.</strong></p>{gaps}'
            '<p>Coverage gaps describe recorded missing classes or health, not the number of unobserved events.</p>'
            '</div></section><section id="findings" tabindex="-1"><h2>Rule findings</h2>'
            '<p>The verdicts are limited to the named rules and supplied recording. '
            'Listed event IDs refer only to that recording.</p><div class="grid">'
            + cards + '</div>' + findings + '</section>')


def render_html(record, report):
    """Render the internally produced record/report pair; no reads or operation execution."""
    matched = _validate(record, report)
    check = record["identity_file_check"]
    receipt = record["replay_receipt"]
    if matched:
        summary = ('<p><strong>Selected file hashes match the declaration. Recorded review only.</strong></p>'
                   '<p>This report was produced; it is not an approval or safety verdict.</p>')
        nav = '<a href="#coverage">Coverage</a><a href="#findings">Rule findings</a>'
        evidence = _replay_html(report, receipt)
        hashes = "".join(_pair(f"Replay {role} SHA-256", receipt["inputs_sha256"][role])
                         for role in ("contract", "manifest", "trace"))
        hashes += _pair("Canonical replay report SHA-256 (not HTML bytes)", receipt["report_sha256"])
    else:
        summary = ('<p><strong>Identity mismatch — reassessment required.</strong></p>'
                   '<p>Manifest and trace selections were not inspected for replay. No rule findings are available.</p>')
        nav, evidence, hashes = "", "", ""
    html = (_HEAD + '<header class="hero"><p class="kicker">PurposeGuard / Offline evidence</p>'
            '<h1>Assessment review</h1>' + summary + '</header>'
            '<nav aria-label="Report sections"><a href="#identity">Selected identity</a>' + nav +
            '<a href="#fingerprints">Fingerprints</a></nav>' + _identity_html(check) + evidence +
            '<section id="fingerprints" tabindex="-1"><h2>Evidence fingerprints</h2><div class="box"><dl>' +
            _pair("Identity declaration SHA-256", check["identity_sha256"]) + hashes +
            '</dl><p>Hashes and logical labels may identify known inputs; they are not anonymization '
            'or proof of who supplied the bytes. Review before sharing.</p></div></section>'
            '<footer><p><strong>Review only.</strong> No component was executed to generate this report. '
            'Source authenticity, installed dependency completeness, runtime binding and safety certification '
            'are not established. Matching files do not establish that they produced the supplied recording.</p>'
            '<a href="#start">Back to summary</a></footer></main></body></html>\n')
    _require(len(html.encode("utf-8")) <= _MAX_HTML)
    return html


def main(argv=None):
    parser = _Parser(prog="python -m purposeguard assessment-report", description=__doc__,
                     add_help=False, allow_abbrev=False)
    parser.add_argument("--help", action="store_true", help="show this help and exit")
    _selectors(parser)
    parser.add_argument("--out", action=StoreOnce, metavar="NEW.html",
                        help="create a new HTML report instead of writing stdout; never overwrite")
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--help"]:
        parser.print_help()
        return 0
    try:
        _require("--help" not in args and len(args) <= 18 + 3 * MAX_DEPENDENCIES)
        selected = parser.parse_args(args)
        output = _path(selected.out) if selected.out is not None else None
        _require(output is None or output.suffix.lower() == ".html")
        record, report = _assessment_details(selected)
        data = render_html(record, report).encode("utf-8")
        if output is None:
            count = sys.stdout.buffer.write(data)
            _require(type(count) is int and count == len(data))
            sys.stdout.buffer.flush()
        else:
            _write_new(output, data)
    except (OSError, ValueError, TypeError, RecursionError, KeyboardInterrupt):
        print("invalid assessment report request", file=sys.stderr)
        return 2
    return int(record["status"] == "identity_mismatch")


if __name__ == "__main__":
    raise SystemExit(main())
