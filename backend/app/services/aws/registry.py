from .base import BaseSecurityScanner

SUPPORTED_SERVICES = {"S3", "EC2", "IAM", "CloudTrail"}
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
