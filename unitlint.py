#!/usr/bin/env python3
"""unitlint - systemd unit file linter.

    unitlint.py check FILE [--json] [--color|--no-color]
    unitlint.py demo [--json] [--color|--no-color]
    unitlint.py version | help
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from unitlint_core import (  # noqa: E402
    VERSION,
    UnitError,
    UnitReadError,
    as_json,
    lint_unit,
    load_unit,
    parse_unit,
    render,
)

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FIXTURE = os.path.join(HERE, "fixtures", "web-api.service")
EXIT_CODES = "Exit codes: 0 no findings · 1 warnings only · 2 a critical finding or bad input"


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="unitlint",
        description="Lint a systemd unit file: missing or relative ExecStart, oneshot restarts, shell syntax, "
                    "ordering-only After=, root services, missing [Install] targets and misplaced directives.",
        epilog=EXIT_CODES,
    )
    ap.add_argument("--version", action="version", version=f"unitlint {VERSION}")
    sub = ap.add_subparsers(dest="command")

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--json", action="store_true", help="machine-readable output")
        p.add_argument("--color", action="store_true", help="force ANSI colours when piped")
        p.add_argument("--no-color", action="store_true", help="plain text")

    chk = sub.add_parser("check", help="lint a unit file")
    chk.add_argument("file", help="path to the .service / .timer / .socket unit file")
    common(chk)
    demo = sub.add_parser("demo", help="lint the bundled fixtures/web-api.service")
    common(demo)
    sub.add_parser("version", help="print the version")
    sub.add_parser("help", help="show this help")
    return ap


def color_mode(args: argparse.Namespace) -> bool | None:
    if args.no_color:
        return False
    if args.color:
        return True
    return None


def run(reader, label: str, args: argparse.Namespace) -> int:
    try:
        unit = reader()
        rep = lint_unit(unit, source_file=label)
    except UnitReadError as exc:
        print(f"unitlint: {exc}", file=sys.stderr)
        return 2
    except UnitError as exc:
        where = f"{label}: line {exc.line}: " if exc.line else f"{label}: "
        print(f"unitlint: {where}{exc}", file=sys.stderr)
        return 2
    sys.stdout.write(as_json(rep) if args.json else render(rep, color_mode(args)))
    return rep.exit_code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return run(lambda: load_unit(args.file), args.file, args)
    if args.command == "demo":
        def _demo():
            try:
                with open(DEFAULT_FIXTURE, "r", encoding="utf-8-sig") as fh:
                    text = fh.read()
            except OSError as exc:
                raise UnitError(f"cannot read {DEFAULT_FIXTURE}: {exc.strerror or exc}") from exc
            return parse_unit(text, source="fixtures/web-api.service")
        return run(_demo, "fixtures/web-api.service", args)
    if args.command == "version":
        print(f"unitlint {VERSION}")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
