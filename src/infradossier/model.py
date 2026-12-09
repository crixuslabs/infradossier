from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class Category(StrEnum):
    COMPUTE = "compute"
    CONTAINER = "container"
    DATABASE = "database"
    STORAGE = "storage"
    NETWORK = "network"
    EDGE = "edge"
    IDENTITY = "identity"
    KEYS = "keys"
    SECRETS = "secrets"
    LOGGING = "logging"
    BACKUP = "backup"
    DNS = "dns"
    MODULE = "module"
    OTHER = "other"


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"high": 0, "medium": 1, "low": 2}[self.value]


class State(StrEnum):
    YES = "yes"
    NO = "no"
    UNSET = "unset"


@dataclass(frozen=True)
class Fact:
    state: State
    detail: str = ""


@dataclass
class Component:
    source: str
    kind: str
    name: str
    address: str
    category: Category
    provider: str
    file: str
    attributes: dict
    namespace: str | None = None
    facts: dict[str, Fact] = field(default_factory=dict)


@dataclass(frozen=True)
class Exposure:
    component: str
    file: str
    kind: str
    ports: str
    source: str


@dataclass(frozen=True)
class Gap:
    severity: Severity
    code: str
    component: str
    file: str
    values: tuple[tuple[str, str], ...] = ()

    @property
    def parameters(self) -> dict[str, str]:
        return dict(self.values)


@dataclass(frozen=True)
class InputFile:
    path: str
    kind: str
    components: int


@dataclass
class Dossier:
    title: str
    files: list[InputFile]
    components: list[Component]
    exposures: list[Exposure]
    gaps: list[Gap]
    skipped: list[tuple[str, str]]
