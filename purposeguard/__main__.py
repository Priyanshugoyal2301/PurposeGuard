"""PurposeGuard's fixed, offline command dispatcher."""

from contextlib import redirect_stderr
from importlib import import_module
import sys

COMMANDS = {
    "review": ("review_demo", True, "Review and run the fixed benign image demo."),
    "report": ("review_report", True, "Render the guided review as offline HTML."),
    "compare": ("compare_dashboard", False, "Render the fixed same-trace policy comparison."),
    "identity": ("assessment_identity", True, "Compare local assessment identity records."),
    "identity-files": ("identity_files", True, "Check selected file bytes against declared assessment hashes."),
    "assessment-record": ("assessment_record", True, "Check measured identity and record local replay evidence."),
    "assessment-report": ("assessment_report", True, "Render selected identity and recorded evidence as offline HTML."),
    "verify": ("verify_release", True, "Run fixed offline regression checks."),
    "purpose": ("purpose_intake", False, "Review explicit fixture choices and draft a v1 contract."),
    "cohort-intake": ("cohort_intake", True, "Review a declared benchmark cohort without scoring or execution."),
    "metadata": ("static_intake", True, "Suggest a review task from fixed installed metadata."),
    "readiness": ("isolation_readiness", True, "Review a simulated isolation-evidence record."),
    "observer": ("attempt_trial", False, "Run the fixed attempt/outcome fixture demonstration."),
    "replay": ("replay", True, "Evaluate local recorded observations under a v1 contract."),
    "receipt": ("evidence_receipt", True, "Create or check an offline replay evidence receipt."),
    "schema-demo": ("schema_validation_trial", True, "Run a fixed benign local JSON Schema validation workflow."),
    "schema-report": ("schema_review_report", True, "Render a fixed benign schema workflow as offline HTML."),
    "source-kit": ("source_kit", True, "Create or check an offline reproducibility source kit."),
    "run-compare": ("run_comparison", True, "Compare two recorded runs under one shared contract."),
    "run-compare-report": ("run_comparison_report", True, "Render recorded-run comparison as offline HTML."),
}


def _help():
    print("Usage: python -m purposeguard <command> [options]\n")
    print("Offline evidence tools for reviewed fixtures and local recorded traces.")
    print("No arbitrary package execution, containment claim, or release approval.\n")
    print("Commands:")
    for name, (_, _, description) in COMMANDS.items():
        print(f"  {name:<10} {description}")
    print("\nUse 'python -m purposeguard <command> --help' for command options.")
    print("Examples:")
    print("  python -m purposeguard review --task preview --read allow --write deny --reviewed")
    print("  python -m purposeguard report --task export --read allow --write allow --reviewed --out demo.html")
    print("  python -m purposeguard compare --walkthrough --out walkthrough.html")
    print("  python -m purposeguard verify --smoke-only")


class _RedactedDiagnostics:
    """Notice but do not retain child diagnostics that may contain caller values."""

    seen = False

    def write(self, text):
        self.seen |= bool(text)
        return len(text)

    def flush(self):
        pass


def _dispatch(command, args):
    module_name, accepts_argv, _ = COMMANDS[command]
    old_argv = sys.argv
    diagnostics = _RedactedDiagnostics()
    try:
        # Set a constant program name for delegated help and legacy argparse entrypoints.
        sys.argv = [f"python -m purposeguard {command}", *args]
        with redirect_stderr(diagnostics):
            entry = import_module(f"purposeguard.{module_name}").main
            try:
                code = entry(args) if accepts_argv else entry()
            except SystemExit as stopped:
                code = stopped.code
    except Exception:
        print(f"PurposeGuard {command} could not complete.", file=sys.stderr)
        return 2
    finally:
        sys.argv = old_argv
    code = code if isinstance(code, int) else (0 if code is None else 1)
    if code and diagnostics.seen:
        print(f"PurposeGuard {command} did not complete. See '{command} --help' for usage.", file=sys.stderr)
    return code


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args in (["-h"], ["--help"]):
        _help()
        return 0
    command, tail = args[0], args[1:]
    if command not in COMMANDS:
        print("Unknown PurposeGuard command. Run 'python -m purposeguard --help'.", file=sys.stderr)
        return 2
    if command == "replay":
        # The historical H1 module is byte-frozen. Validate single selections
        # at the supported CLI boundary without changing the evaluator.
        singleton = {"--contract", "--manifest", "--trace", "--format", "--out"}
        seen = set()
        for arg in tail:
            option = arg.partition("=")[0]
            if option in singleton:
                if option in seen:
                    print("Invalid replay options. Use each selector once.", file=sys.stderr)
                    return 2
                seen.add(option)
    if command == "observer" and any(arg.split("=", 1)[0] == "--worker" for arg in tail):
        print("Invalid observer options. Run 'python -m purposeguard observer --help'.", file=sys.stderr)
        return 2
    return _dispatch(command, tail)


if __name__ == "__main__":
    raise SystemExit(main())
