from __future__ import annotations

AWS_SERVICE_PERMISSIONS: dict[str, list[str]] = {
    "STS": [
        "sts:GetCallerIdentity",
    ],
    "S3": [
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketEncryption",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketLifecycleConfiguration",
        "s3:GetBucketLogging",
        "s3:GetBucketPolicy",
        "s3:GetBucketVersioning",
        "s3:ListAllMyBuckets",
    ],
    "EC2": [
        "ec2:DescribeRegions",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeInstances",
        "ec2:DescribeVolumes",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeNatGateways",
        "ec2:DescribeAddresses",
    ],
    "VPC": [
        "ec2:DescribeVpcs",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeSubnets",
    ],
    "IAM": [
        "iam:ListUsers",
        "iam:ListMFADevices",
        "iam:ListAccessKeys",
        "iam:GetUser",
        "iam:GetAccountPasswordPolicy",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "iam:GetRole",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
    ],
    "RDS": [
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "rds:DescribeDBSnapshots",
    ],
    "Lambda": [
        "lambda:ListFunctions",
        "lambda:GetFunction",
        "lambda:GetFunctionConfiguration",
    ],
    "DynamoDB": [
        "dynamodb:ListTables",
        "dynamodb:DescribeTable",
    ],
    "EBS": [
        "ec2:DescribeVolumes",
    ],
    "KMS": [
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
    ],
    "CloudTrail": [
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
    ],
    "CloudWatch": [
        "logs:DescribeLogGroups",
    ],
    "SNS": [
        "sns:ListTopics",
        "sns:GetTopicAttributes",
    ],
    "SQS": [
        "sqs:ListQueues",
        "sqs:GetQueueAttributes",
    ],
    "API Gateway": [
        "apigateway:GET",
    ],
    "CloudFront": [
        "cloudfront:ListDistributions",
        "cloudfront:GetDistribution",
    ],
    "Route 53": [
        "route53:ListHostedZones",
        "route53:GetHostedZone",
    ],
    "ACM": [
        "acm:ListCertificates",
        "acm:DescribeCertificate",
    ],
    "ECR": [
        "ecr:DescribeRepositories",
        "ecr:DescribeImages",
    ],
    "ECS": [
        "ecs:ListClusters",
        "ecs:DescribeClusters",
    ],
    "EKS": [
        "eks:ListClusters",
        "eks:DescribeCluster",
    ],
    "ELB": [
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeTargetGroups",
    ],
    "WAF": [
        "wafv2:ListWebACLs",
        "wafv2:GetWebACL",
    ],
    "ElastiCache": [
        "elasticache:DescribeCacheClusters",
    ],
    "OpenSearch": [
        "es:ListDomainNames",
        "es:DescribeElasticsearchDomain",
    ],
    "Redshift": [
        "redshift:DescribeClusters",
    ],
    "Backup": [
        "backup:ListBackupPlans",
        "backup:GetBackupPlan",
    ],
    "EventBridge": [
        "events:ListEventBuses",
        "events:DescribeEventBus",
    ],
    "Step Functions": [
        "states:ListStateMachines",
        "states:DescribeStateMachine",
    ],
    "Auto Scaling": [
        "autoscaling:DescribeAutoScalingGroups",
    ],
    "Glue": [
        "glue:GetDatabases",
        "glue:GetSecurityConfigurations",
    ],
    "Kinesis": [
        "kinesis:ListStreams",
        "kinesis:DescribeStreamSummary",
    ],
}


def get_service_permission_map() -> dict[str, list[str]]:
    return {service: sorted(set(actions)) for service, actions in AWS_SERVICE_PERMISSIONS.items()}


def get_required_permissions() -> dict[str, list[str]]:
    try:
        from .registry import SCANNER_REGISTRY

        permissions: dict[str, list[str]] = {}
        for service_name, scanner_cls in SCANNER_REGISTRY.items():
            required = getattr(scanner_cls, "required_permissions", [])
            if required:
                permissions[service_name] = sorted(set(required))

        for service_name, actions in AWS_SERVICE_PERMISSIONS.items():
            permissions.setdefault(service_name, sorted(set(actions)))

        return {service: sorted(set(actions)) for service, actions in sorted(permissions.items())}
    except Exception:
        return get_service_permission_map()


def get_all_required_actions() -> list[str]:
    actions: set[str] = set()
    for permissions in get_required_permissions().values():
        actions.update(permissions)
    return sorted(actions)
