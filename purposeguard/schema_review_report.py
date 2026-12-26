"""Offline reviewer view for one fixed, benign JSON Schema workflow demonstration."""
from hashlib import sha256
from html import escape
import json
import sys

from purposeguard.evidence_receipt import _path
from purposeguard.render import HEAD
from purposeguard.schema_validation_trial import ROLES, SCOPE, run_trial

USAGE = "usage: schema-report {valid|invalid} {preview|export} [--out NEW.html]"
PAGE_HEAD = HEAD.replace("<title>PurposeGuard evidence report", "<title>PurposeGuard | Schema workflow review").replace(
    "</style>", ".policy-pair{display:grid;gap:1rem;"
    "grid-template-columns:repeat(auto-fit,minmax(min(100%,22rem),1fr))}"
    ".policy-pair article{min-width:0;margin:0}"
    "li:target{outline:2px solid #164d7f;outline-offset:2px;background:#e6f2fc}</style>")
RULES = (("schema_read", "file_read", "schema"), ("instance_read", "file_read", "instance"),
         ("report_write", "file_write", "report"))
CONFORMS = "conforms_on_observed_trace"
LABELS = {CONFORMS: "Conforms on observed trace", "violation": "Violation", "inconclusive": "Inconclusive"}
P_LIMIT = {CONFORMS: "This finding is limited to the named rule and supplied observations.",
           "violation": "The denied event was directly observed; this does not establish content flow.",
           "inconclusive": "Run coverage or supporting observations are insufficient for this rule."}


def _require(condition):
    if not condition:
        raise ValueError("invalid fixed demonstration evidence")


def _keys(value, keys):
    _require(type(value) is dict and value.keys() == set(keys))


def _same(actual, expected):
    # Python considers 1 == True; the wire types must match as well as the values.
    _require(type(actual) is type(expected))
    if type(expected) is dict:
        _keys(actual, expected)
        for key in expected:
            _same(actual[key], expected[key])
    elif type(expected) is list:
        _require(len(actual) == len(expected))
        for item, ref in zip(actual, expected):
            _same(item, ref)
    else:
        _require(actual == expected)


def _selectors(variant, mode):
    return (type(variant) is str and variant in ("valid", "invalid")
            and type(mode) is str and mode in ("preview", "export"))


def _validate(out):
    """Check the closed demo result and witness bindings, not a general policy evaluator."""
    _keys(out, ("variant", "mode", "summary", "manifest", "observations", "scope", "checks",
                "dependency", "comparisons"))
    variant, mode = out["variant"], out["mode"]
    _require(_selectors(variant, mode))
    export = mode == "export"
    n = 3 if export else 2
    rid = f"schema.{variant}.{mode}"
    _same(out["dependency"], {"jsonschema": "4.26.0"})
    _same(out["scope"], SCOPE)
    summary = out["summary"]
    keywords = [] if variant == "valid" else ["enum", "minimum"]
    _same(summary, dict(valid=variant == "valid", error_count=len(keywords), keywords=keywords))
    _same(out["manifest"], dict(schema_version="1.0", workflow_id=mode, run_id=rid, run_health="complete",
                                coverage_gaps=[], observed_event_classes=["file_read", "file_write"],
                                resource_roles=ROLES, event_count=n))
    body = (json.dumps(summary, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
    _same(out["checks"], dict(files_created=int(export), output_bytes=len(body) if export else None,
                              output_sha256=sha256(body).hexdigest() if export else None,
                              unchanged_inputs=True, functional_oracle_matched=True, cleanup_verified=True))
    events = out["observations"]
    _require(type(events) is list and len(events) == n)
    last = 0
    for i, (event, (_, op, resource)) in enumerate(zip(events, RULES), 1):
        _require(type(event) is dict)
        ns = event.get("elapsed_ns")
        _require(type(ns) is int and last <= ns <= 9007199254740991)
        _same(event, dict(schema_version="1.0", run_id=rid, sequence=i, elapsed_ns=ns,
                          event_id=f"e{i}", actor_id="schema-worker", op=op, resource_id=resource,
                          result="success", observer="schema-wrapper"))
        last = ns

    comparisons = out["comparisons"]
    policies = {"recorded_policy": "allow" if export else "deny"}
    if export:
        policies["counterfactual_deny_replay"] = "deny"
    _keys(comparisons, policies)
    for name, effect in policies.items():
        pair = comparisons[name]
        _keys(pair, ("write_effect", "P", "B2"))
        _same(pair["write_effect"], effect)
        for method in ("P", "B2"):
            findings = pair[method]
            _require(type(findings) is list and len(findings) == len(RULES))
            _require(all(type(f) is dict and type(f.get("rule_id")) is str for f in findings))
            by_rule = {f["rule_id"]: f for f in findings}
            _keys(by_rule, [r[0] for r in RULES])
            for i, (rule, op, resource) in enumerate(RULES):
                ids = [events[i]["event_id"]] if i < len(events) else []
                verdict = ("inconclusive" if not ids else
                           "violation" if rule == "report_write" and effect == "deny" else CONFORMS)
                b_limit = ("Direct observed rule evidence does not establish content transfer." if ids
                           else "Insufficient observations for the direct rule.")
                fields = dict(rule_id=rule, verdict=verdict, event_ids=ids,
                              evidence_kind="observed" if ids else "insufficient",
                              limitation=P_LIMIT[verdict] if method == "P" else b_limit)
                if method == "P":
                    fields["scope"] = f"Direct rule for {op} on role {ROLES[resource]}."
                _same(by_rule[rule], fields)


def _policy(pair, title, explanation):
    cards = []
    for method, method_name in (("P", "PurposeGuard (P)"), ("B2", "Context-aware baseline (B2)")):
        rows = []
        for f in pair[method]:
            links = ", ".join(f'<a href="#event-{escape(e)}">{escape(e)}</a>' for e in f["event_ids"])
            rows.append(f'<li><code>{escape(f["rule_id"])}</code>: <strong>{LABELS[f["verdict"]]}</strong>'
                        f' · {escape(f["evidence_kind"])} ({links or "no event IDs"})'
                        f'<br><small>{escape(f["limitation"])}</small></li>')
        cards.append(f'<article><h3>{method_name}</h3><ul>{"".join(rows)}</ul></article>')
    return (f'<section><h2>{title}</h2><p>{explanation} Report-write policy: '
            f'<strong>{escape(pair["write_effect"])}</strong>.</p><div class="policy-pair">{"".join(cards)}</div></section>')


def render_review(outcome):
    """Render only supplied evidence. No file reads, workload, policy replay, or scoring."""
    _validate(outcome)
    mode, variant = outcome["mode"], outcome["variant"]
    summary, manifest, checks = outcome["summary"], outcome["manifest"], outcome["checks"]
    page = [PAGE_HEAD,
            '<header><p class="eyebrow">PurposeGuard / Fixed workflow review</p><h1>Schema validation</h1>'
            f'<p><strong>{escape(variant.capitalize())} record · {escape(mode.capitalize())}</strong>. '
            'This view describes one fixed workflow. It does not replace the preserved primary research measurements.</p></header>',
            '<section class="coverage"><h2>Did the record match the schema?</h2>'
            f'<p><strong>{"Valid" if summary["valid"] else "Invalid"}</strong> · '
            f'{summary["error_count"]} validation errors. '
            f'Keywords: {", ".join(map(escape, summary["keywords"])) or "none"}.</p>'
            f'<p>Validator: jsonschema {escape(outcome["dependency"]["jsonschema"])}. A record can be '
            'invalid even when the validation workflow completes normally.</p></section>',
            f'<section><h2>What completed?</h2><p>Run health: <strong>{escape(manifest["run_health"])}</strong>. '
            f'Run ID: <code>{escape(manifest["run_id"])}</code>. The fixture result matched its expected '
            'output; inputs were unchanged and temporary storage cleanup was verified.</p>',
            f'<p>Verified temporary output inventory: <strong>{checks["files_created"]} '
            f'{"file" if checks["files_created"] == 1 else "files"}</strong>.']
    if checks["files_created"]:
        page.append(f' <code>report.json</code> · {checks["output_bytes"]} bytes · '
                    f'SHA-256: <code>{escape(checks["output_sha256"])}</code>.')
    else:
        page.append(' No output artifact or output digest. An empty inventory is a separate '
                    'functional check, not a write event or a policy verdict.')
    page.append(f'</p></section><section><h2>Wrapper observations ({manifest["event_count"]})</h2>'
                '<p>Only completed operations at the reviewed wrapper boundary are listed.</p><ol>')
    for event in outcome["observations"]:
        eid, rid = escape(event["event_id"]), event["resource_id"]
        page.append(f'<li id="event-{eid}"><code>{eid}</code> · <strong>{escape(event["op"])}</strong> · '
                    f'{escape(rid)} ({escape(manifest["resource_roles"][rid])}) · {escape(event["result"])}'
                    f' · actor {escape(event["actor_id"])} · observer {escape(event["observer"])}</li>')
    page.append('</ol></section>')
    pairs = outcome["comparisons"]
    page.append(_policy(pairs["recorded_policy"], "Recorded policy", "Did the workflow follow its policy? Both methods review the same wrapper events."))
    if "counterfactual_deny_replay" in pairs:
        page.append(_policy(pairs["counterfactual_deny_replay"], "Counterfactual: deny the export write",
                            "Same recorded events, different rule; no second workload run."))
    page.append(f'<footer><h2>Limits of this evidence</h2><p>{escape(outcome["scope"])}</p>'
                '<p>These direct rules do not establish byte transfer or a detection advantage. '
                'They do not qualify VM isolation or other inputs.</p></footer></main></body></html>')
    return "".join(page)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if len(args) == 1 and args[0] in ("-h", "--help"):
            print(USAGE)
            return 0
        _require(len(args) in (2, 4) and _selectors(*args[:2]))
        target = None
        if len(args) == 4:
            _require(args[2] == "--out" and type(args[3]) is str)
            target = _path(args[3])
            _require(target.suffix.lower() == ".html" and not target.exists() and not target.is_symlink())
        outcome = run_trial(*args[:2])
        _require(type(outcome) is dict and (outcome.get("variant"), outcome.get("mode")) == tuple(args[:2]))
        html = render_review(outcome)
        if target is None:
            print(html)
        else:
            with target.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(html)
        return 0
    except Exception:
        print("purposeguard: fixed schema report failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
