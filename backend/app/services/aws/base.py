from dataclasses import dataclass
from typing import Any


def normalize_region(region: Any, fallback: str = "global") -> str:
    if region is None:
        return fallback
    value = str(region).strip()
    if not value or value.lower() in {"none", "null"}:
        return fallback
    return value


@dataclass
class DiscoveredResource:
    service: str
    region: str
    resource_id: str
    resource_type: str
    arn: str | None = None

    def __post_init__(self):
        self.region = normalize_region(self.region, "global")


class BaseSecurityScanner:
    service_name = ""
    required_permissions: list[str] = []

    def discover_resources(self, session, region: str) -> list[DiscoveredResource]:
        return []

    def scan(self, session, resource, scan, connection) -> list[Any]:
        return []

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection) -> list[Any]:
        raise NotImplementedError
