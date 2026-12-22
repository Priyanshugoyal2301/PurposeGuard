"""Render the fixed metadata benchmark's image comparison as offline HTML."""
import argparse
from html import escape
from pathlib import Path
import sys

from purposeguard.metadata_benchmark import evaluate
from purposeguard.render import HEAD, HEALTH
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, help="create a new local HTML file; otherwise print to stdout")
    args = parser.parse_args()
    try:
        if args.out is not None:
            destination = _local(args.out)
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
