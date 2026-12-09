from __future__ import annotations

from collections.abc import Iterator

import hcl2

from infradossier.catalog import terraform_category, terraform_provider
from infradossier.model import Category, Component
from infradossier.values import as_text, strip_markers

HCL_OPTIONS = hcl2.SerializationOptions(strip_string_quotes=True, with_comments=False)


def parse_hcl(text: str, path: str) -> list[Component]:
    document = hcl2.loads(text, serialization_options=HCL_OPTIONS)
    components = []
    for group in document.get("resource", []):
        for resource_type, instances in group.items():
            for name, attributes in instances.items():
                components.append(
                    resource_component(
                        resource_type,
                        name,
                        f"{resource_type}.{name}",
                        strip_markers(attributes),
                        path,
                    )
                )
    for group in document.get("module", []):
        for name, attributes in group.items():
            cleaned = strip_markers(attributes)
            components.append(
                Component(
                    source="terraform",
                    kind="module",
                    name=name,
                    address=f"module.{name}",
                    category=Category.MODULE,
                    provider=as_text(cleaned.get("source")) or "",
                    file=path,
                    attributes=cleaned,
                )
            )
    return components


def resource_component(
    resource_type: str, name: str, address: str, attributes: dict, path: str
) -> Component:
    return Component(
        source="terraform",
        kind=resource_type,
        name=name,
        address=address,
        category=terraform_category(resource_type),
        provider=terraform_provider(resource_type),
        file=path,
        attributes=attributes,
    )


def looks_like_plan(document: object) -> bool:
    if not isinstance(document, dict):
        return False
    is_plan = "planned_values" in document
    is_state = "values" in document and "terraform_version" in document
    return is_plan or is_state


def _module_resources(module: dict) -> Iterator[dict]:
    yield from module.get("resources", [])
    for child in module.get("child_modules", []):
        yield from _module_resources(child)


def parse_plan(document: dict, path: str) -> list[Component]:
    values = document.get("planned_values") or document.get("values") or {}
    components = []
    for resource in _module_resources(values.get("root_module", {})):
        if resource.get("mode", "managed") != "managed":
            continue
        components.append(
            resource_component(
                resource["type"],
                resource["name"],
                resource.get("address", f"{resource['type']}.{resource['name']}"),
                resource.get("values") or {},
                path,
            )
        )
    return components
