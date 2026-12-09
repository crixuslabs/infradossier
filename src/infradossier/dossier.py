from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from infradossier.checks import analyze
from infradossier.kubernetes import parse_manifests
from infradossier.model import Component, Dossier, InputFile
from infradossier.terraform import looks_like_plan, parse_hcl, parse_plan

SKIPPED_DIRECTORIES = frozenset(
    {".git", ".terraform", "node_modules", ".venv", "venv", "__pycache__"}
)
SUFFIXES = frozenset({".tf", ".json", ".yaml", ".yml"})


def _candidate_files(path: Path) -> Iterator[tuple[Path, Path]]:
    if path.is_file():
        yield path, path.parent
        return
    for candidate in sorted(path.rglob("*")):
        relative_parts = candidate.relative_to(path).parts
        if any(part in SKIPPED_DIRECTORIES for part in relative_parts):
            continue
        if candidate.is_file() and candidate.suffix.lower() in SUFFIXES:
            yield candidate, path


def _display_path(file: Path, base: Path) -> str:
    return file.relative_to(base).as_posix()


def _read_file(file: Path, display: str) -> tuple[str, list[Component]] | None:
    content = file.read_text(encoding="utf-8")
    suffix = file.suffix.lower()
    if suffix == ".tf":
        return "terraform", parse_hcl(content, display)
    if suffix == ".json":
        document = json.loads(content)
        if looks_like_plan(document):
            return "terraform", parse_plan(document, display)
        return None
    components = parse_manifests(content, display)
    return ("kubernetes", components) if components else None


def build_dossier(paths: list[Path], title: str) -> Dossier:
    files: list[InputFile] = []
    components: list[Component] = []
    skipped: list[tuple[str, str]] = []
    for path in paths:
        for file, base in _candidate_files(path):
            display = _display_path(file, base)
            try:
                result = _read_file(file, display)
            except Exception as error:  # noqa: BLE001 - one unreadable file must not stop the dossier
                first_line = (
                    str(error).strip().splitlines()[0]
                    if str(error).strip()
                    else type(error).__name__
                )
                skipped.append((display, first_line[:160]))
                continue
            if result is None:
                continue
            kind, found = result
            files.append(InputFile(display, kind, len(found)))
            components.extend(found)
    findings = analyze(components)
    return Dossier(
        title=title,
        files=files,
        components=components,
        exposures=findings.exposures,
        gaps=findings.gaps,
        skipped=skipped,
    )
