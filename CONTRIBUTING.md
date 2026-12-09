# Contributing

Bug reports, wrong findings, new resource types and translations are welcome.

## Reporting a wrong finding

Open an issue with the smallest Terraform or Kubernetes snippet that shows it, and say what you expected. Remove anything secret first.

Security problems in infradossier itself go through private reporting; see [SECURITY.md](SECURITY.md).

## Development

```sh
python -m venv .venv
. .venv/bin/activate        # on Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
ruff format --check .
ruff check .
```

## Where things live

- `catalog.py`: which resource types belong to which category.
- `checks.py`: the facts and findings for each resource type. Every handler takes a component and adds facts, exposures or gaps.
- `i18n.py`: all text in English and Hungarian. A test fails if the two languages do not have the same keys.
- `render.py`: Markdown and JSON output.

A new check needs a fixture in `tests/fixtures/` and an assertion in `tests/test_infradossier.py`, plus its message in both languages.

## Releasing

Update `CHANGELOG.md` and the version in `pyproject.toml` and `src/infradossier/__init__.py`, then push a `vX.Y.Z` tag. The release workflow builds the package, attests it, publishes it to PyPI through trusted publishing and creates the GitHub release.
