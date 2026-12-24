"""Render the fixed metadata benchmark's image comparison as offline HTML."""
import argparse
from html import escape
from pathlib import Path
import sys

from purposeguard.cli_options import StoreOnce
from purposeguard.metadata_benchmark import evaluate
from purposeguard.render import EVIDENCE, HEAD, HEALTH
from purposeguard.replay import _local

CASES = (
    ("preview", "Actual preview", "Separate workflow execution; no export."),
    ("export", "Actual export: allow policy", "One recorded export execution under its allow policy."),
    ("export_policy_counterfactual", "Policy-only replay: deny policy",
     "The fixed benchmark reuses the actual export trace; no second export was executed."),
)
VERDICT = {
    "violation": "Contract violation",
    "inconclusive": "Inconclusive",
    "conforms_on_observed_trace": "Conforms on this trace",
}
ENDPOINTS = ("output_write_authorization", "possible_dependency")


def _cards(report):
    if (report["endpoints"] != list(ENDPOINTS) or report["exact_byte_dependency_scored"] is not False):
        raise ValueError("unexpected comparison scope")
    rows = [row for row in report["cases"] if row["family"] == "image"]
    by_id = {row["case"]: row for row in rows}
    names = [name for name, _, _ in CASES]
    if len(rows) != 3 or set(names) != set(by_id):
        raise ValueError("unexpected review cases")
    preview, export, replay = (by_id[name] for name in names)
    if (preview["run_id"] == export["run_id"] or export["run_id"] != replay["run_id"]
            or export["health"] != replay["health"] or export["evidence"] != replay["evidence"]):
        raise ValueError("inconsistent fixed comparison")
    return by_id


def render_comparison(report):
    """Render an internally produced fixed benchmark result, never arbitrary uploads."""
    by_id = _cards(report)
    cards = []
    navigation = []
    for index, (name, title, note) in enumerate(CASES):
        row = by_id[name]
        health, health_note = HEALTH[row["health"]]
        verdicts, reference, events = row["P"], row["B2"], row["evidence"]
        if not all(isinstance(items, list) and len(items) == 2 for items in (verdicts, reference, events)):
            raise ValueError("invalid comparison endpoints")
        coverage = f"<strong>Coverage: {health}.</strong> {health_note}"
        match_note = ("Both comparators gave the same results here." if verdicts == reference
                      else "The comparators differ on at least one rule here.")
        details = []
        for i, label in enumerate(("Output write", "Possible dependency")):
            ids = events[i]
            if not isinstance(ids, list) or not all(isinstance(event, str) for event in ids):
                raise ValueError("invalid evidence IDs")
            evidence = ", ".join(f"<code>{escape(event)}</code>" for event in ids) or "None listed"
            details.append(
                f"<details><summary>{label}: {VERDICT[verdicts[i]]}</summary>"
                f"<p>Equal-input reference: {VERDICT[reference[i]]}</p>"
                f"<p>PurposeGuard evidence event IDs: {evidence}</p></details>"
            )
        cards.append(
            f'<article aria-labelledby="case-{index}"><h3 id="case-{index}">{title}</h3>'
            f'<p>{note}</p><p>Recorded run: <code>{escape(row["run_id"])}</code></p>'
            f'<p>{coverage}</p><p>{match_note}</p>{"".join(details)}</article>'
        )
        navigation.append(f'<li><a href="#case-{index}">{title}</a></li>')
    head = HEAD.replace("<title>PurposeGuard evidence report</title>",
                        "<title>PurposeGuard policy comparison</title>").replace(
        "</style>",
        ".pair{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,21rem),1fr))}"
        ".pair article{margin:0}summary{cursor:pointer;margin:.5rem 0}"
        "summary:focus-visible{outline:3px solid #164d7f;outline-offset:3px}</style>",
    )
    return (
        head + '<header><p class="eyebrow">PurposeGuard / Controlled image demo</p>'
        '<h1>Why did the verdict change?</h1><p>The same export trace is evaluated under two policies. '
        'The policy changes; the observed execution does not. Coverage is limited to the reviewed wrapper-provided application-level file observations.</p></header>'
        f'<nav aria-label="Compare cases"><ul>{"".join(navigation)}</ul></nav>'
        '<section aria-labelledby="export-comparison"><h2 id="export-comparison">Compare export policies</h2>'
        f'<div class="pair">{cards[1]}{cards[2]}</div></section>'
        '<section aria-labelledby="preview-case"><h2 id="preview-case">Separate preview execution</h2>'
        f'{cards[0]}</section><footer><p>One controlled image case, not a security or detection-rate claim. '
        'A possible dependency is not proof that content transferred; exact byte dependence was not scored.'
        '</p><a href="#start">Back to comparison summary</a></footer></main></body></html>'
    )


# Descriptions name changes to the inputs, not the verdicts. Verdicts below
# always come from the evaluator, including when a rule cannot be decided.
WALK_VIEWS = {
    "recorded_export": ("Recorded export", "One execution", "The original write policy and recorded events."),
    "deny_same_trace": ("Change the policy", "Replay only", "The events stay the same; the policy now forbids writing."),
    "missing_write": ("Remove an observation", "Replay only", "Restore the allow policy but omit the write from the visible trace."),
}

# Historical, fixed measurements from checkpoints/PG-EVAL-0005.md. Rendering
# the live example must not execute H1 again or read its private raw results.
H1_SECTION = """
<section class="research" aria-labelledby="research"><p class="eyebrow">Separate research result / H1</p>
<h2 id="research">The holdout comparison was a tie.</h2>
<p>On two project-authored workload families (XML validation and PCM interleaving),
PurposeGuard and the context-aware baseline B2 each matched <strong>26/26</strong> expected
verdicts, evidence kinds and ordered event IDs.</p>
<dl><div><dt>15 decisions</dt><dd>6 conforming, 9 violations</dd></div>
<div><dt>11 abstentions</dt><dd>All 11 were correctly inconclusive</dd></div>
<div><dt>2 families</dt><dd>3 executions and 6 replay-only views</dd></div></dl>
<p>These 26 related rule outcomes are not 26 independent applications. No detection advantage
was demonstrated. These are recorded Linux benchmark results, not scores for the image demo above.
Source: <code>PG-EVAL-0005</code>.</p></section>
"""

WALK_STYLE = """
.walk header{padding-bottom:1rem;border-bottom:2px solid #244b62}
.walk .trail{display:flex;flex-wrap:wrap;gap:.5rem 1.1rem}
.walk article{margin:0;min-width:0}.walk h3{margin:.3rem 0}
.walk .cards{display:grid;gap:.7rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr))}
.walk .kind,.walk .result{font-weight:700}.walk .kind{text-transform:uppercase;font-size:.8rem;letter-spacing:.06em;color:#29566d}
.walk .result{border-left:4px solid #3b6478;padding-left:.55rem}
.walk .ledger{padding-inline-start:1.7rem}.walk .ledger li{padding:.35rem .2rem}
.walk .research{border-top:3px solid #345d69;background:#e8f2f1;padding:1rem;border-radius:.25rem}
.walk code{font-size:.93em}.walk :focus-visible{outline:3px solid #164d7f;outline-offset:3px}
"""


def render_walkthrough(record):
    """Show one assembled internal walkthrough; no external page inputs or uploads."""
    if record["format_version"] != "1" or [v["id"] for v in record["views"]] != list(WALK_VIEWS):
        raise ValueError("unexpected walkthrough version or view set")
    ledger, links = [], {}
    for index, event in enumerate(record["observations"], 1):
        eid = event["event_id"]
        if eid in links:
            raise ValueError("duplicate source event ID")
        anchor = f"obs-{index}"
        links[eid] = f'<a href="#{anchor}"><code>{escape(eid)}</code></a>'
        op = {"file_read": "Read", "file_write": "Write"}[event["op"]]
        result = {"success": "succeeded", "failure": "failed"}[event["result"]]
        ledger.append(f'<li id="{anchor}"><strong>{op} {result}</strong> on '
                      f'<code>{escape(event["resource_id"])}</code> (event <code>{escape(eid)}</code>).</li>')
    # These narrative labels promise the same full trace for the policy replay
    # and the original order minus writes for the coverage-only projection.
    source = list(links)
    without_writes = [e["event_id"] for e in record["observations"] if e["op"] != "file_write"]
    if ([v["visible_event_ids"] for v in record["views"]] != [source, source, without_writes]
            or [v["write_policy"] for v in record["views"]] != ["allow", "deny", "allow"]
            or [v["run_health"] for v in record["views"]] != ["complete", "complete", "partial"]):
        raise ValueError("mismatched policy or coverage projection")
    cards = []
    for index, view in enumerate(record["views"], 1):
        name, kind, change = WALK_VIEWS[view["id"]]
        finding = view["finding"]
        visible, references = view["visible_event_ids"], finding["event_ids"]
        if not set(references) <= set(visible) <= links.keys():
            raise ValueError("evidence outside visible trace")
        shown = ", ".join(links[eid] for eid in visible) or "None"
        support = ", ".join(links[eid] for eid in references) or "None"
        decision = VERDICT[finding["verdict"]]
        evidence, meaning = EVIDENCE[finding["evidence_kind"]]
        health, health_note = HEALTH[view["run_health"]]
        gaps = "".join(f"<li>{escape(gap)}</li>" for gap in view["coverage_gaps"])
        gap_note = f"<ul>{gaps}</ul>" if gaps else ""
        policy = {"allow": "Allowed", "deny": "Forbidden"}[view["write_policy"]]
        cards.append(f'<article id="view-{view["id"]}"><span class="kind">{index:02d} / {kind}</span><h3>{name}</h3><p>{change}</p>'
                     f'<p><strong>Declared write policy:</strong> {policy}<br><strong>Capture:</strong> {health}</p>'
                     f'<p class="result">{decision}</p><p>Visible events: {shown}<br>Supporting events: {support}</p>'
                     f'<details><summary>Evidence and limits: {name}</summary><p><strong>{evidence}.</strong> {meaning}</p>'
                     f'<p>{health_note}</p>{gap_note}<p>Rule <code>{escape(finding["rule_id"])}</code>: '
                     f'{escape(finding["scope"])}</p><p>{escape(finding["limitation"])}</p></details></article>')
    head = (HEAD.replace("<title>PurposeGuard evidence report</title>", "<title>PurposeGuard / Evidence walkthrough</title>")
            .replace("</style>", WALK_STYLE + "</style>").replace('<main id="start">', '<main class="walk" id="start">'))
    return (head + '<header><p class="eyebrow">PurposeGuard / Offline evidence walkthrough</p>'
            '<h1>When is writing a file a violation?</h1>'
            '<p>The declared task is to export the dimensions of one fixed test image. '
            'The example contract allows the program to read the image and write a metadata catalog. '
            'PurposeGuard checks the recorded operations against that declaration; it does not guess intent.</p>'
            '</header><nav class="trail" aria-label="Walkthrough sections"><a href="#observed">Observed events</a>'
            '<a href="#views">Compare the evidence</a><a href="#research">Separate H1 result</a></nav>'
            '<section aria-labelledby="observed"><h2 id="observed">What actually happened?</h2>'
            f'<p>Recorded run: <code>{escape(record["source_run_id"])}</code>. Only the first view ran the fixed workload. '
            'Opening this saved page runs nothing.</p>'
            f'<ol class="ledger">{"".join(ledger)}</ol></section><section aria-labelledby="views">'
            '<h2 id="views">One execution, three views of the write rule</h2>'
            f'<div class="cards">{"".join(cards)}</div>'
            '<p><strong>Inconclusive is not a pass.</strong> If the write is missing from a partial trace, '
            'the reviewer cannot tell from that trace whether the write happened. A violation is a mismatch '
            'with a declared rule, not proof of malicious intent.</p></section>'
            f'<p><strong>Scope:</strong> {escape(record["scope"])} A read followed by a write does not prove '
            'which bytes influenced the output. This is not a software safety verdict.</p>' + H1_SECTION
            + '<footer><a href="#start">Back to the declared task</a></footer></main></body></html>')


class _DashboardParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Invalid comparison options. Use --help for usage.\n")


def main():
    parser = _DashboardParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, action=StoreOnce, help="create a new local HTML file; otherwise print to stdout")
    parser.add_argument("--walkthrough", action="store_true",
                        help="show the reviewed export, two replay views and the separate H1 result")
    args = parser.parse_args()
    try:
        if args.out is not None:
            destination = _local(args.out)
            if destination.exists() or destination.is_symlink():
                raise FileExistsError("output already exists")
        if args.walkthrough:
            from purposeguard.evidence_walkthrough import build_walkthrough
            page = render_walkthrough(build_walkthrough())
        else:
            page = render_comparison(evaluate())
        if args.out is None:
            print(page)
        else:
            with destination.open("x", encoding="utf-8") as stream:
                stream.write(page)
    except (OSError, ValueError, KeyError, TypeError):
        print("The local comparison dashboard could not be produced.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
