"""Render two recorded runs under one shared contract as a standalone offline HTML report."""
import sys

from purposeguard.cli_options import StoreOnce
from purposeguard.replay import InputError
from purposeguard.run_comparison import _comparison_details, _LIMITS, _Parser
from purposeguard.run_comparison_html import render_html
from purposeguard.source_kit import _path, _write_new


def main(argv=None):
    parser = _Parser(prog="python -m purposeguard run-compare-report", description=__doc__,
                     allow_abbrev=False, add_help=False)
    for role in _LIMITS:
        parser.add_argument("--" + role.replace("_", "-"), required=True, action=StoreOnce)
    parser.add_argument("--out", action=StoreOnce, metavar="NEW.html",
                        help="create a new HTML file instead of writing to stdout; never overwrite")
    parser.add_argument("--help", action="store_true", help="show this help and exit")
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--help"]:
        parser.print_help()
        return 0
    try:
        if "--help" in args:
            raise InputError("standalone help only")
        selection = parser.parse_args(args)
        output = _path(selection.out) if selection.out is not None else None
        if output is not None and output.suffix.lower() != ".html":
            raise InputError("HTML destination required")
        # Validate both recordings and render everything before creating a destination.
        comparison, missing_classes = _comparison_details(selection)
        data = render_html(comparison, missing_classes=missing_classes).encode("utf-8")
        if output is None:
            sys.stdout.buffer.write(data)
        else:
            _write_new(output, data)
    except (OSError, ValueError, TypeError, RecursionError):
        print("invalid run comparison report request", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
