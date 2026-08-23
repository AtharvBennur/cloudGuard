from .base import BaseSecurityScanner
from .scanners import SCANNERS

SUPPORTED_SERVICES: set[str] = set()
DISCOVERABLE_SERVICES = {
    "S3", "EC2", "VPC", "IAM", "RDS", "Lambda", "DynamoDB", "EBS", "KMS",
    "CloudTrail", "CloudWatch", "SNS", "SQS", "API Gateway", "CloudFront", "ECR",
    "ECS", "EKS", "ELB", "WAF", "Route 53", "ACM", "ElastiCache", "OpenSearch",
    "Redshift", "Backup", "EventBridge", "Step Functions", "Auto Scaling", "Glue", "Kinesis",
}

SCANNER_REGISTRY: dict[str, type[BaseSecurityScanner]] = {}


def register_scanner(scanner_class: type[BaseSecurityScanner]):
    if not scanner_class.service_name:
        raise ValueError("A scanner must define service_name")
    SCANNER_REGISTRY[scanner_class.service_name] = scanner_class
    return scanner_class


def get_permission_manifest() -> dict[str, list[str]]:
    manifest: dict[str, list[str]] = {}
    for service_name, scanner_cls in SCANNER_REGISTRY.items():
        permissions = list(getattr(scanner_cls, "required_permissions", []))
        if permissions:
            manifest[service_name] = sorted(set(permissions))
    return manifest


for scanner_class in SCANNERS:
    register_scanner(scanner_class)
    SUPPORTED_SERVICES.add(scanner_class.service_name)
