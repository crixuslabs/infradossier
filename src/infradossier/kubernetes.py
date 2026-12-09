from __future__ import annotations

import yaml

from infradossier.catalog import kubernetes_category
from infradossier.model import Component


def _documents(text: str) -> list[dict]:
    found = []
    for document in yaml.safe_load_all(text):
        if not isinstance(document, dict):
            continue
        if document.get("kind") == "List":
            found.extend(
                item for item in document.get("items", []) if isinstance(item, dict)
            )
        else:
            found.append(document)
    return found


def is_manifest(document: dict) -> bool:
    return "apiVersion" in document and "kind" in document


def parse_manifests(text: str, path: str) -> list[Component]:
    components = []
    for document in _documents(text):
        if not is_manifest(document):
            continue
        metadata = document.get("metadata") or {}
        kind = str(document["kind"])
        name = str(metadata.get("name", "unnamed"))
        cluster_scoped = kind in {
            "ClusterRole",
            "ClusterRoleBinding",
            "PersistentVolume",
            "StorageClass",
            "Namespace",
        }
        namespace = (
            None if cluster_scoped else str(metadata.get("namespace", "default"))
        )
        address = (
            f"{kind}/{name}" if namespace is None else f"{namespace}/{kind}/{name}"
        )
        components.append(
            Component(
                source="kubernetes",
                kind=kind,
                name=name,
                address=address,
                category=kubernetes_category(kind),
                provider="kubernetes",
                file=path,
                attributes=document,
                namespace=namespace,
            )
        )
    return components


def pod_spec(manifest: dict) -> dict:
    kind = manifest.get("kind")
    spec = manifest.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    return (spec.get("template") or {}).get("spec") or {}


def containers(spec: dict) -> list[dict]:
    found = []
    for key in ("initContainers", "containers"):
        found.extend(item for item in spec.get(key) or [] if isinstance(item, dict))
    return found
