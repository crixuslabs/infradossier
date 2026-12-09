from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from infradossier import __version__
from infradossier.dossier import build_dossier
from infradossier.i18n import LANGUAGES
from infradossier.model import Severity
from infradossier.render import render_json, render_markdown


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="infradossier",
        description=(
            "Generate a system documentation draft from Terraform files, Terraform "
            "plan JSON and Kubernetes manifests."
        ),
    )
    parser.add_argument("paths", nargs="+", type=Path, help="files or directories")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--language", choices=LANGUAGES, default="en")
    parser.add_argument("--title", help="system name for the document heading")
    parser.add_argument(
        "--output", type=Path, help="write to this file instead of stdout"
    )
    parser.add_argument(
        "--fail-on",
        choices=[severity.value for severity in Severity],
        help="exit with status 1 when an item to review has this severity or higher",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(argv)
    missing = [str(path) for path in arguments.paths if not path.exists()]
    if missing:
        print(
            f"infradossier: no such file or directory: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 2
    title = arguments.title or arguments.paths[0].resolve().name
    dossier = build_dossier(arguments.paths, title)
    today = date.today()
    if arguments.format == "json":
        rendered = render_json(dossier, today)
    else:
        rendered = render_markdown(dossier, arguments.language, today)
    if arguments.output:
        arguments.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(rendered)
    if arguments.fail_on:
        threshold = Severity(arguments.fail_on).rank
        if any(gap.severity.rank <= threshold for gap in dossier.gaps):
            return 1
    return 0
