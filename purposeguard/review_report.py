"""Render the fixed guided image review as offline HTML."""

from html import escape
from pathlib import Path
import sys

from purposeguard.purpose_intake import CHOICES, TASKS, _ArgumentParser
from purposeguard.render import HEAD, render_report
from purposeguard.replay import InputError, _local
from purposeguard.review_demo import review_demo

STATUSES = {
    "completed": "Reviewed fixture completed",
    "review_incomplete": "Review incomplete",
    "blocked_by_demo_gate": "Blocked by the demo gate",
    "fixture_check_failed": "Fixture check failed",
}


def render_review(outcome):
    """Use the v1 renderer only for the report returned by a completed demo."""
    intake = outcome["intake"]
    status = outcome["status"]
    title = STATUSES[status]
    rows = "".join(
        f'<li><code>{escape(row["operation"])}</code> on <code>{escape(row["role"])}</code>: '
        f'<strong>{escape(row["decision"])}</strong> (suggestion: {escape(row["suggestion"])})</li>'
        for row in intake["checklist"]
    )
    pending = "".join(f"<li>{escape(item)}</li>" for item in intake["pending"])
    pending_html = f"<ul>{pending}</ul>" if pending else ""
    reason = f'<p>{escape(outcome["reason"])}</p>' if "reason" in outcome else ""
    executed = outcome["execution_attempted"] is True
    execution = "Fixture execution attempted." if executed else "Fixture not executed. No replay report was generated."
    output = outcome["output_created_in_private_temp"]
    artifact = (
        "<p>An artifact was created and checked in private temporary storage; it was not retained.</p>"
        if output is True and outcome["fixture_check_passed"] is True else (
            "<p>No output artifact was created.</p>" if executed and output is False else ""
        )
    )
    section = (
        '<section class="coverage" aria-labelledby="guided-review" tabindex="0">'
        f'<h2 id="guided-review">{title}</h2><p>Task: <strong>{escape(intake["task"])}</strong>. '
        f'{escape(intake["purpose"])}</p><p>{execution}</p>{reason}{artifact}'
        f'<p>{escape(outcome["scope"])}</p><h3>Declared review checklist</h3><ul>{rows}</ul>{pending_html}'
        '<p>Suggestions do not authorize operations. Review is self-declared, not authenticated.</p></section>'
    )
    if status == "completed":
        if not executed or outcome["fixture_check_passed"] is not True or not isinstance(outcome["report"], dict):
            raise ValueError("completed review lacks verified evidence")
        html = render_report(outcome["report"])
        marker = "</header>"
        if marker not in html:
            raise ValueError("unrecognized evidence layout")
        return html.replace(marker, marker + section, 1)
    if status == "fixture_check_failed":
        section += "<p>No completed evidence report is shown for this failed fixture check.</p>"
    return (
        HEAD.replace("<title>PurposeGuard evidence report</title>", "<title>PurposeGuard guided review</title>")
        + '<header><p class="eyebrow">PurposeGuard / Controlled image demo</p>'
        '<h1>Guided purpose review</h1></header>' + section + "</main></body></html>"
    )


def main(argv=None):
    parser = _ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--task", required=True, choices=TASKS)
    parser.add_argument("--read", default="unknown", choices=CHOICES)
    parser.add_argument("--write", default="unknown", choices=CHOICES)
    parser.add_argument("--reviewed", action="store_true")
    parser.add_argument("--out", type=Path, help="create a new local HTML file; otherwise write to stdout")
    args = parser.parse_args(argv)
    try:
        target = _local(args.out) if args.out is not None else None
        if target is not None and (target.exists() or target.is_symlink()):
            raise FileExistsError("output already exists")
        outcome = review_demo(args.task, args.read, args.write, reviewed=args.reviewed)
        page = render_review(outcome)
        if target is None:
            print(page)
        else:
            with target.open("x", encoding="utf-8") as stream:
                stream.write(page)
    except (InputError, OSError, TypeError, ValueError, KeyError):
        print("The local guided review could not be rendered.", file=sys.stderr)
        return 2
    return 2 if outcome["status"] == "fixture_check_failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
