"""Present a v1 same-contract comparison without opening files or executing a workflow."""
from html import escape
import re

from purposeguard.run_comparison import _CLASS_GAPS, _LIMITATION

_SIDES = ("prior", "current")
_FLAGS = ("source_authenticated", "safety_certified", "cross_run_event_identity_established")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}")
_SHA = re.compile(r"[0-9a-f]{64}")
_VERDICT = {"violation": "Violation", "inconclusive": "Inconclusive",
            "conforms_on_observed_trace": "Conforms on observed trace"}
_KIND = {"insufficient": "Insufficient evidence", "observed": "Observed",
         "possible_dependency": "Possible dependency"}
_HEALTH = {"complete": "Complete", "partial": "Partial", "failed": "Failed"}


def _require(test):
    if not test:
        raise ValueError("invalid recorded-run comparison")


def _keys(obj, *keys):
    _require(type(obj) is dict and obj.keys() == set(keys))


def _text(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _validate(data):
    _keys(data, "comparison_version", "scope", *_FLAGS, "contract_sha256", *_SIDES,
          "findings", "verdict_changes", "limitation")
    _require(all(type(data[k]) is str for k in ("comparison_version", "scope", "limitation"))
             and data["comparison_version"] == "1.0" and data["scope"] == "same_contract_recorded_runs"
             and data["limitation"] == _LIMITATION and all(data[k] is False for k in _FLAGS)
             and _text(data["contract_sha256"], _SHA))
    for side in _SIDES:
        summary = data[side]
        _keys(summary, "run_health", "coverage_gap_count", "manifest_sha256", "trace_sha256")
        health, gaps = summary["run_health"], summary["coverage_gap_count"]
        _require(type(health) is str and health in _HEALTH and type(gaps) is int
                 and (gaps == 0 if health == "complete" else 1 <= gaps <= 3)
                 and all(_text(summary[k], _SHA) for k in ("manifest_sha256", "trace_sha256")))
    # Digest fields are declarations, not authentication. Identical declarations
    # must not contradict the deterministic comparison's observable summaries.
    a, b = (data[side] for side in _SIDES)
    same_manifest = a["manifest_sha256"] == b["manifest_sha256"]
    if same_manifest:
        _require(all(a[key] == b[key] for key in ("run_health", "coverage_gap_count")))
    same_inputs = same_manifest and a["trace_sha256"] == b["trace_sha256"]
    rows = data["findings"]
    _require(type(rows) is list and 1 <= len(rows) <= 256)
    previous, changed = "", 0
    for row in rows:
        _keys(row, "rule_id", *_SIDES, "verdict_changed")
        rule = row["rule_id"]
        _require(_text(rule, _ID) and rule > previous)
        previous = rule
        for side in _SIDES:
            finding = row[side]
            _keys(finding, "evidence_kind", "verdict", "event_ids")
            kind, verdict, ids = (finding[k] for k in ("evidence_kind", "verdict", "event_ids"))
            _require(type(kind) is str and kind in _KIND and type(verdict) is str and verdict in _VERDICT)
            _require(type(ids) is list and len(ids) <= 128 and all(_text(i, _ID) for i in ids)
                     and len(set(ids)) == len(ids))
            _require((verdict == "inconclusive") == (kind == "insufficient") == (not ids)
                     and (kind != "possible_dependency" or len(ids) == 2))
            health, gaps = (data[side][key] for key in ("run_health", "coverage_gap_count"))
            _require((health != "failed" or verdict == "inconclusive") and
                     (health == "complete" or verdict != "conforms_on_observed_trace"))
            if health == "partial":
                _require((gaps < 3 or not ids) and (gaps < 2 or kind != "possible_dependency"))
        a, b = row["prior"], row["current"]
        if same_inputs:
            _require(a == b)
        # A given rule has one selector kind and effect in the shared contract.
        if "insufficient" not in (a["evidence_kind"], b["evidence_kind"]):
            _require(a["evidence_kind"] == b["evidence_kind"])
            if a["evidence_kind"] == "possible_dependency":
                _require(a["verdict"] == b["verdict"])
        delta = a["verdict"] != b["verdict"]
        _require(row["verdict_changed"] is delta)
        changed += delta
    _require(type(data["verdict_changes"]) is int and data["verdict_changes"] == changed)


def _validate_missing_classes(comparison, details):
    _keys(details, *_SIDES)
    for side in _SIDES:
        names = details[side]
        summary = comparison[side]
        count = summary["coverage_gap_count"] - (summary["run_health"] != "complete")
        _require(type(names) is list and len(names) == count
                 and all(type(name) is str and name in _CLASS_GAPS.values() for name in names)
                 and names == sorted(set(names)))
    if comparison["prior"]["manifest_sha256"] == comparison["current"]["manifest_sha256"]:
        _require(details["prior"] == details["current"])


_HEAD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>PurposeGuard | Recorded run comparison</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f5f7f8;color:#172c34;font:1rem/1.5 system-ui,sans-serif}
main{max-width:68rem;margin:auto;padding:clamp(1rem,4vw,3rem);overflow-wrap:anywhere}
h1,h2,h3,h4{line-height:1.2;margin:0 0 .55rem}h1{font-size:clamp(2rem,5vw,3.15rem);letter-spacing:-.035em}
h2{font-size:1.45rem}h3{font-size:1.16rem}p{margin:.4rem 0}.hero{background:#12383d;color:#fff;border-radius:.8rem;padding:clamp(1.1rem,4vw,2.1rem)}
.kicker,.overline{font-weight:700;font-size:.82rem;letter-spacing:.07em;text-transform:uppercase}.kicker{color:#c4efdd}
nav{display:flex;flex-wrap:wrap;gap:.5rem 1.2rem;padding:1rem 0}a{color:#16516d;text-underline-offset:.18em}
a:focus-visible,summary:focus-visible{outline:3px solid #005b75;outline-offset:3px}section:target{outline:2px solid #236471;outline-offset:.25rem}
section{margin:1.5rem 0}article,.box{border:1px solid #9dabb0;background:#fff;border-radius:.6rem;padding:1rem}
article{margin:.9rem 0}.pair{display:grid;gap:.8rem;grid-template-columns:1fr}.pair>*{min-width:0}
@media(min-width:45rem){.pair{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}}
.panel{background:#f3f6f7;border-left:.2rem solid #81949a;padding:.8rem}.chip{display:inline-block;padding:.15rem .55rem;border:1px solid #8a9c9e;border-radius:1rem;font-weight:650;font-size:.85rem}
.changed{background:#fff2dc;border-color:#b68130;color:#643e08}.same{background:#edf4f2;color:#314b43}
code{font: .92em ui-monospace,monospace;overflow-wrap:anywhere}dl{margin:.6rem 0}dt{font-weight:650}dd{margin:0 0 .6rem}
summary{cursor:pointer;font-weight:650}footer{border-top:1px solid #adbcc1;padding-top:1rem}.overline{color:#41616b}
</style></head><body><main>"""


def _health_panel(side, summary, names=None):
    details = ""
    if names is not None:
        labels = ", ".join(f"<code>{escape(name)}</code>" for name in names) or "None reported"
        details = f"<p>Replay-reported unobserved contract-required event classes: {labels}</p>"
    return (f'<div class="box"><h3>{side.title()} recording</h3>'
            f'<p>Run health: <strong>{_HEALTH[summary["run_health"]]}</strong></p>'
            f'<p>Reported coverage gaps: {summary["coverage_gap_count"]}</p>{details}</div>')


def _evidence_panel(side, finding):
    kind = finding["evidence_kind"]
    witnesses = ", ".join(f"<code>{escape(i)}</code>" for i in finding["event_ids"]) or "None displayed"
    caveat = ("<p>Ordered observations suggest a possible dependency, not proven content transfer.</p>"
              if kind == "possible_dependency" else "")
    return (f'<div class="panel"><h4>{side.title()} recording</h4><p><strong>{_VERDICT[finding["verdict"]]}</strong></p>'
            f'<p>Evidence: {_KIND[kind]}</p><p>Local event IDs: {witnesses}</p>{caveat}</div>')


def render_html(comparison, *, missing_classes=None):
    """Review displayed verdicts and optional same-replay missing classes, not source authenticity."""
    _validate(comparison)
    if missing_classes is not None:
        _validate_missing_classes(comparison, missing_classes)
    rows, changes = comparison["findings"], comparison["verdict_changes"]
    cards = []
    for row in sorted(rows, key=lambda r: (not r["verdict_changed"], r["rule_id"])):
        badge = ('<span class="chip changed">Changed verdict</span>' if row["verdict_changed"]
                 else '<span class="chip same">Same verdict</span>')
        panels = "".join(_evidence_panel(side, row[side]) for side in _SIDES)
        cards.append(f'<article><h3><code>{escape(row["rule_id"])}</code></h3><p>{badge}</p>'
                     f'<div class="pair">{panels}</div></article>')
    coverage = "".join(_health_panel(side, comparison[side],
                                     None if missing_classes is None else missing_classes[side])
                       for side in _SIDES)
    hashes = [f'<dt>Shared contract SHA-256</dt><dd><code>{escape(comparison["contract_sha256"])}</code></dd>']
    for side in _SIDES:
        for role in ("manifest", "trace"):
            hashes.append(f'<dt>{side.title()} {role} SHA-256</dt>'
                          f'<dd><code>{escape(comparison[side][role + "_sha256"])}</code></dd>')
    return (_HEAD + '<header class="hero"><p class="kicker">PurposeGuard / Evidence review</p>'
            '<h1>Recorded run comparison</h1><p>Two recordings. One shared contract. Neither workload was run to produce this view.</p>'
            f'<p><strong>{changes} of {len(rows)} rule verdicts changed.</strong></p></header>'
            '<nav aria-label="Report sections"><a href="#coverage">Coverage</a><a href="#findings">Rule findings</a>'
            '<a href="#inputs">Input fingerprints</a></nav>'
            '<section id="coverage" tabindex="-1"><h2>Capture coverage</h2><p>Health is limited to the declared scope. '
            'Gap counts are replay-reported entries, not counts of missing events.</p>'
            f'<div class="pair">{coverage}</div></section>'
            '<section id="findings" tabindex="-1"><h2>Rule findings</h2><p>Changed verdicts appear first. '
            'The same verdict does not imply the same evidence. A change can reflect a difference in coverage.</p>'
            '<p>Event IDs belong only to their own recording. Matching IDs across sides do not establish event identity. '
            'Each list shows up to 128 witnesses.</p>' + "".join(cards) + '</section>'
            '<section id="inputs" tabindex="-1"><h2>Input fingerprints</h2><details><summary>Inspect exact SHA-256 values</summary>'
            '<p>These identify the bytes used for replay, not who supplied them.</p><dl>' + "".join(hashes) +
            '</dl></details></section><footer><strong>Scope:</strong> ' + escape(comparison["limitation"]) +
            '</footer></main></body></html>\n')
