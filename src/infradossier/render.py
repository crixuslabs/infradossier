from __future__ import annotations

import json
import re
from datetime import date

from infradossier import __version__
from infradossier.catalog import WORKLOAD_KINDS
from infradossier.i18n import has_text, text
from infradossier.model import Category, Component, Dossier, Fact

DATA_CATEGORIES = (Category.DATABASE, Category.STORAGE)
DATA_FACTS = (
    "encryption_at_rest",
    "encryption_in_transit",
    "public_access",
    "backups",
)
WORKLOAD_FACTS = (
    "images",
    "replicas",
    "runs_as_non_root",
    "privileged",
    "resource_limits",
)


def cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip() or "-"


def table(headers: list[str], rows: list[list[object]]) -> list[str]:
    lines = [
        "| " + " | ".join(cell(header) for header in headers) + " |",
        "|" + "|".join(" --- " for _ in headers) + "|",
    ]
    lines.extend("| " + " | ".join(cell(value) for value in row) + " |" for row in rows)
    return lines


def translate_detail(language: str, detail: str) -> str:
    days = re.fullmatch(r"(\d+) days", detail)
    if days:
        return text(language, "detail.days", days=days.group(1))
    key = f"detail.{detail}"
    return text(language, key) if has_text(language, key) else detail


def describe_fact(language: str, fact: Fact | None) -> str:
    if fact is None:
        return "-"
    label = text(language, f"state.{fact.state}")
    if not fact.detail:
        return label
    detail = translate_detail(language, fact.detail)
    if fact.state == "yes" and fact.detail != "default":
        return detail
    return f"{label} ({detail})"


def section(lines: list[str], language: str, key: str) -> None:
    lines.extend(["", f"## {text(language, key)}", ""])


def render_markdown(dossier: Dossier, language: str, generated_on: date) -> str:
    lines = [f"# {text(language, 'title', title=dossier.title)}", ""]
    lines.append(
        text(
            language,
            "generated",
            date=generated_on.isoformat(),
            version=__version__,
            files=len(dossier.files),
        )
    )
    lines.extend(["", f"> {text(language, 'draft')}"])

    section(lines, language, "section.scope")
    terraform_files = sum(1 for item in dossier.files if item.kind == "terraform")
    kubernetes_files = sum(1 for item in dossier.files if item.kind == "kubernetes")
    lines.append(
        text(
            language,
            "scope.summary",
            components=len(dossier.components),
            terraform=terraform_files,
            kubernetes=kubernetes_files,
        )
    )
    lines.append("")
    lines.extend(
        table(
            [
                text(language, "column.file"),
                text(language, "column.type"),
                text(language, "column.components"),
            ],
            [[f"`{item.path}`", item.kind, item.components] for item in dossier.files],
        )
    )
    if dossier.skipped:
        lines.extend(["", text(language, "scope.skipped"), ""])
        lines.extend(f"- `{path}`: {reason}" for path, reason in dossier.skipped)

    section(lines, language, "section.inventory")
    for category in Category:
        members = [
            component
            for component in dossier.components
            if component.category == category
        ]
        if not members:
            continue
        lines.extend([f"### {text(language, f'category.{category.value}')}", ""])
        lines.extend(
            table(
                [
                    text(language, "column.component"),
                    text(language, "column.type"),
                    text(language, "column.provider"),
                    text(language, "column.file"),
                ],
                [
                    [
                        f"`{component.address}`",
                        component.kind,
                        component.provider,
                        f"`{component.file}`",
                    ]
                    for component in members
                ],
            )
        )
        lines.append("")

    section(lines, language, "section.exposure")
    if dossier.exposures:
        lines.extend(
            table(
                [
                    text(language, "column.component"),
                    text(language, "column.exposure"),
                    text(language, "column.ports"),
                    text(language, "column.source"),
                    text(language, "column.file"),
                ],
                [
                    [
                        f"`{exposure.component}`",
                        text(language, f"exposure.{exposure.kind}"),
                        exposure.ports,
                        exposure.source,
                        f"`{exposure.file}`",
                    ]
                    for exposure in dossier.exposures
                ],
            )
        )
    else:
        lines.append(text(language, "none"))

    section(lines, language, "section.data")
    data_stores = [c for c in dossier.components if c.category in DATA_CATEGORIES]
    if data_stores:
        lines.extend(
            table(
                [text(language, "column.component"), text(language, "column.type")]
                + [text(language, f"fact.{key}") for key in DATA_FACTS],
                [
                    [f"`{c.address}`", c.kind]
                    + [describe_fact(language, c.facts.get(key)) for key in DATA_FACTS]
                    for c in data_stores
                ],
            )
        )
    else:
        lines.append(text(language, "none"))

    for key, category in (
        ("section.identity", Category.IDENTITY),
        ("section.logging", Category.LOGGING),
    ):
        section(lines, language, key)
        members = [c for c in dossier.components if c.category == category]
        lines.extend(
            _simple_listing(language, members) if members else [text(language, "none")]
        )

    section(lines, language, "section.workloads")
    workloads = [
        c
        for c in dossier.components
        if c.source == "kubernetes" and c.kind in WORKLOAD_KINDS
    ]
    if workloads:
        lines.extend(
            table(
                [text(language, "column.component"), text(language, "column.namespace")]
                + [text(language, f"fact.{key}") for key in WORKLOAD_FACTS],
                [
                    [f"`{c.kind}/{c.name}`", c.namespace]
                    + [
                        describe_fact(language, c.facts.get(key))
                        for key in WORKLOAD_FACTS
                    ]
                    for c in workloads
                ],
            )
        )
    else:
        lines.append(text(language, "none"))

    section(lines, language, "section.review")
    if dossier.gaps:
        lines.extend(
            table(
                [
                    text(language, "column.severity"),
                    text(language, "column.component"),
                    text(language, "column.finding"),
                    text(language, "column.file"),
                ],
                [
                    [
                        text(language, f"severity.{gap.severity}"),
                        f"`{gap.component}`"
                        if gap.component
                        else text(language, "whole-configuration"),
                        text(language, f"gap.{gap.code}", **gap.parameters),
                        f"`{gap.file}`" if gap.file else "-",
                    ]
                    for gap in dossier.gaps
                ],
            )
        )
    else:
        lines.append(text(language, "none"))

    section(lines, language, "section.manual")
    lines.append(text(language, "manual.intro"))
    lines.append("")
    lines.extend(f"- [ ] {text(language, f'manual.{index}')}" for index in range(1, 8))
    return "\n".join(lines) + "\n"


def _simple_listing(language: str, members: list[Component]) -> list[str]:
    return table(
        [
            text(language, "column.component"),
            text(language, "column.type"),
            text(language, "column.file"),
        ],
        [[f"`{c.address}`", c.kind, f"`{c.file}`"] for c in members],
    )


def render_json(dossier: Dossier, generated_on: date) -> str:
    document = {
        "tool": {"name": "infradossier", "version": __version__},
        "generated": generated_on.isoformat(),
        "title": dossier.title,
        "files": [vars(item) for item in dossier.files],
        "skipped": [
            {"path": path, "reason": reason} for path, reason in dossier.skipped
        ],
        "components": [
            {
                "address": c.address,
                "kind": c.kind,
                "category": c.category.value,
                "provider": c.provider,
                "source": c.source,
                "file": c.file,
                "namespace": c.namespace,
                "facts": {
                    key: {"state": fact.state.value, "detail": fact.detail}
                    for key, fact in c.facts.items()
                },
            }
            for c in dossier.components
        ],
        "exposures": [vars(exposure) for exposure in dossier.exposures],
        "gaps": [
            {
                "severity": gap.severity.value,
                "code": gap.code,
                "component": gap.component,
                "file": gap.file,
                "message": text("en", f"gap.{gap.code}", **gap.parameters),
                "parameters": gap.parameters,
            }
            for gap in dossier.gaps
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
