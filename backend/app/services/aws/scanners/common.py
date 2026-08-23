from __future__ import annotations

from ast import literal_eval
from typing import Any, Iterable

from botocore.exceptions import ClientError

from ....models import Finding
from ..base import normalize_region


def make_finding(scan, connection, *, service: str, rule_id: str, title: str, description: str, severity: str, resource_type: str, resource_id: str, remediation: str, arn: str | None = None, resource_region: str | None = None):
    region = normalize_region(resource_region or getattr(connection, "region", None), "us-east-1")
    return Finding(
        organization_id=scan.organization_id,
        scan_id=scan.id,
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        service=service,
        source="CLOUDGUARD_NATIVE",
        resource_type=resource_type,
        resource_id=resource_id,
        resource_arn=arn,
        account_id=connection.account_id,
        region=region,
        remediation=remediation,
    )


def call_paginated(client, operation: str, key_name: str, **kwargs):
    paginator = client.get_paginator(operation)
    return paginator.paginate(**kwargs).build_full_result().get(key_name, [])


def list_items(client, operation: str, key_name: str, **kwargs):
    try:
        resp = client.__getattribute__(operation)(**kwargs)
        return resp.get(key_name, [])
    except ClientError:
        return []


def has_public_cidrs(permissions: Iterable[dict[str, Any]]) -> bool:
    for permission in permissions or []:
        for ip_range in permission.get("IpRanges", []):
            if ip_range.get("CidrIp") == "0.0.0.0/0":
                return True
        for ipv6_range in permission.get("Ipv6Ranges", []):
            if ipv6_range.get("CidrIpv6") == "::/0":
                return True
    return False


def has_star_principal(policy: Any) -> bool:
    if not isinstance(policy, dict):
        return False
    statements = policy.get("Statement", [])
    if not isinstance(statements, list):
        statements = [statements]
    for statement in statements:
        principal = statement.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict) and principal.get("AWS") == "*":
            return True
        if isinstance(principal, list) and "*" in principal:
            return True
        if isinstance(principal, str) and principal == "*":
            return True
    return False


def policy_allows_public_access(policy: Any) -> bool:
    if not isinstance(policy, dict):
        return False
    statements = policy.get("Statement", [])
    if not isinstance(statements, list):
        statements = [statements]
    for statement in statements:
        effect = statement.get("Effect")
        principal = statement.get("Principal")
        action = statement.get("Action")
        if effect != "Allow":
            continue
        if principal in ("*", {"AWS": "*"}):
            return True
        if isinstance(action, str) and action in {"*", "s3:*", "logs:*", "ec2:*"}:
            return True
    return False
