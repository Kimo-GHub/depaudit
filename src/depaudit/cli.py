"""Command line interface."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, report
from .audit import audit
from .http import Client
from .models import SEVERITIES, DepAuditError
from .osv import OSV, default_cache
from .registry import Registry

EXIT_OK, EXIT_VULNERABLE, EXIT_ERROR = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="depaudit",
        description="Check Python and Node dependencies for known vulnerabilities, using OSV.dev.",
        epilog="Exit codes: 0 nothing at or above the --fail-on level, 1 vulnerabilities found, "
        "2 the audit could not be completed.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        default=[Path(".")],
        metavar="PATH",
        help="project directory, requirements.txt, package.json or package-lock.json (default: .)",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the report to a file")
    parser.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "none"),
        default="low",
        metavar="LEVEL",
        help="lowest severity that makes the command fail: low, medium, high, critical or none "
        "(default: low). Vulnerabilities with no published severity always count.",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="ID",
        help="ignore a CVE, GHSA or PYSEC identifier; can be repeated",
    )
    parser.add_argument("--no-dev", action="store_true", help="leave out npm development dependencies")
    parser.add_argument(
        "--no-resolve",
        action="store_true",
        help="do not ask the registries which version a range such as ^1.2 installs",
    )
    parser.add_argument("--strict", action="store_true", help="fail if any dependency could not be checked")
    parser.add_argument("--no-cache", action="store_true", help="do not read or write the advisory cache")
    parser.add_argument("--no-color", action="store_true", help="plain text output")
    parser.add_argument("--version", action="version", version="depaudit " + __version__)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    options = _parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # old Windows consoles are not UTF-8
    client = Client()
    try:
        result = audit(
            options.paths,
            OSV(client, None if options.no_cache else default_cache()),
            Registry(client),
            include_dev=not options.no_dev,
            ignore=options.ignore,
            resolve=not options.no_resolve,
        )
        if options.format == "text":
            colour = (
                not options.output and not options.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()
            )
            width = shutil.get_terminal_size((100, 24)).columns if not options.output else 100
            content = report.text(result, colour, width)
        else:
            content = {"json": report.to_json, "markdown": report.markdown, "sarif": report.sarif}[options.format](
                result
            )
        if options.output:
            options.output.write_text(content, encoding="utf-8")
        else:
            sys.stdout.write(content)
    except (DepAuditError, OSError) as error:
        print("depaudit: error: %s" % error, file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("depaudit: interrupted", file=sys.stderr)
        return EXIT_ERROR
    if options.strict and result.skipped:
        print("depaudit: error: %d dependencies were not checked" % len(result.skipped), file=sys.stderr)
        return EXIT_ERROR
    return EXIT_VULNERABLE if result.fails(options.fail_on) else EXIT_OK
