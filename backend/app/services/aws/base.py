from dataclasses import dataclass
from typing import Any


@dataclass
class DiscoveredResource:
    service: str
    region: str
    resource_id: str
    resource_type: str
    arn: str | None = None


class BaseSecurityScanner:
    service_name = ""

    def discover_resources(self, session, region: str) -> list[DiscoveredResource]:
        raise NotImplementedError

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection) -> list[Any]:
        raise NotImplementedError
