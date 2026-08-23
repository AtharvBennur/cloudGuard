from app.services.aws.base import DiscoveredResource, normalize_region
from app.services.aws.registry import SCANNER_REGISTRY, SUPPORTED_SERVICES


def test_region_normalization_handles_missing_and_global_values():
    assert normalize_region(None, "us-east-1") == "us-east-1"
    assert normalize_region("", "global") == "global"
    assert normalize_region(" global ", "us-east-1") == "global"
    assert DiscoveredResource("IAM", None, "alice", "AWS::IAM::User").region == "global"


def test_registry_contains_all_implemented_service_scanners():
    assert len(SCANNER_REGISTRY) >= 31
    assert len(SUPPORTED_SERVICES) >= 31
    required = {
        "S3",
        "EC2",
        "VPC",
        "IAM",
        "RDS",
        "Lambda",
        "DynamoDB",
        "EBS",
        "KMS",
        "CloudTrail",
        "CloudWatch",
        "SNS",
        "SQS",
        "API Gateway",
        "CloudFront",
        "Route 53",
        "ACM",
        "ECR",
        "ECS",
        "EKS",
        "ELB",
        "WAF",
        "ElastiCache",
        "OpenSearch",
        "Redshift",
        "Backup",
        "EventBridge",
        "Step Functions",
        "Auto Scaling",
        "Glue",
        "Kinesis",
    }
    assert required.issubset(SUPPORTED_SERVICES)
