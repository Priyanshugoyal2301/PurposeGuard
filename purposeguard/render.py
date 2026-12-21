"""Render an already validated report as standalone HTML with no external assets."""
from html import escape

VERDICTS = {
    "violation": "Contract violations",
    "inconclusive": "Inconclusive",
    "conforms_on_observed_trace": "Conforms on this trace",
}
HEALTH = {
    "complete": ("Complete", "Completeness is limited to the declared capture scope."),
    "partial": ("Partial", "Some observations are missing. Findings that depend on them may be inconclusive."),
    "failed": ("Failed", "This run cannot establish conformance."),
}
EVIDENCE = {
    "observed": ("Observed evidence", "The IDs identify events recorded in this trace."),
    "possible_dependency": ("Possible dependency", "This is not proof that content transferred."),
    "insufficient": ("Insufficient evidence", "The available evidence does not resolve this rule."),
}

HEAD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>PurposeGuard evidence report</title><style>
*{box-sizing:border-box}
body{margin:0;background:#f3f6fa;color:#182539;font:1rem/1.55 system-ui,sans-serif}
main{margin:auto;max-width:70rem;padding:clamp(1rem,4vw,3rem);overflow-wrap:anywhere}
header,section,nav,footer{margin-bottom:1.25rem}
h1,h2,h3{line-height:1.2}
h1{font-size:clamp(2rem,6vw,3.5rem);margin:.4rem 0}
article,.coverage{background:#fff;border:1px solid #adbfd2;border-radius:.65rem;padding:1rem;margin:1rem 0}
article h3{margin:0}
.eyebrow{font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#284d71}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,11rem),1fr));gap:.6rem}
dt{font-weight:700}dd{margin:0}
a{color:#164d7f}a:focus-visible{outline:3px solid #164d7f;outline-offset:3px}
ul{padding-inline-start:1.3rem}
</style></head><body><main id="start">
"""


def _item(finding):
    label, explanation = EVIDENCE[finding["evidence_kind"]]
    ids = finding["event_ids"]
    items = "".join(f"<li><code>{escape(eid)}</code></li>" for eid in ids)
    events = f"<p>Referenced event IDs:</p><ul>{items}</ul>" if items else "<p>No event IDs listed.</p>"
    return (
        f'<article><h3>Rule <code>{escape(finding["rule_id"])}</code></h3>'
        f'<p><strong>Scope:</strong> {escape(finding["scope"])}</p>'
        f"<p><strong>{label}.</strong> {explanation}</p>"
        f'<p><strong>Limitation:</strong> {escape(finding["limitation"])}</p>{events}</article>'
    )


def render_report(report):
    """Render decoded report data previously validated against the repository schema."""
    if report.get("schema_version") != "1.0":
        raise ValueError("Unsupported PurposeGuard report version")
    health, health_note = HEALTH[report["run_health"]]
    groups = {key: [] for key in VERDICTS}
    for finding in report["findings"]:
        groups[finding["verdict"]].append(_item(finding))
    gaps = "".join(f"<li>{escape(gap)}</li>" for gap in report["coverage_gaps"])
    gap_html = f"<ul>{gaps}</ul>" if gaps else "<p>No coverage gaps were recorded.</p>"
    metadata = "".join(
        f"<div><dt>{label}</dt><dd><code>{escape(report[key])}</code></dd></div>"
        for key, label in (("run_id", "Run"), ("workflow_id", "Workflow"),
                           ("contract_id", "Contract"), ("contract_version", "Contract version"))
    )
    summary = "".join(
        f'<li><a href="#result-{i}">{label}: {len(groups[key])}</a></li>'
        for i, (key, label) in enumerate(VERDICTS.items())
    )
    results = "".join(
        f'<section aria-labelledby="result-{i}"><h2 id="result-{i}">{label} ({len(groups[key])})</h2>'
        + ("".join(groups[key]) or "<p>No findings in this category.</p>") + "</section>"
        for i, (key, label) in enumerate(VERDICTS.items())
    )
    return (
        HEAD + '<header><p class="eyebrow">PurposeGuard / Single-run report</p><h1>Evidence report</h1>'
        "<p>This report evaluates a declared workflow against a supplied trace. "
        "It does not establish that a component is safe or malicious.</p></header>"
        f'<dl>{metadata}</dl><section class="coverage" aria-labelledby="coverage">'
        f'<h2 id="coverage">Run coverage</h2><p><strong>{health}.</strong> {health_note}</p>{gap_html}</section>'
        f'<nav aria-labelledby="results"><h2 id="results">Rule results</h2><ul>{summary}</ul></nav>'
        f'{results}<footer><a href="#start">Back to report summary</a></footer></main></body></html>'
    )
