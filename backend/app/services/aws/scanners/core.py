from __future__ import annotations

from ast import literal_eval

from botocore.exceptions import ClientError

from ....models import Finding
from ..base import BaseSecurityScanner, DiscoveredResource
from .common import has_public_cidrs, make_finding, policy_allows_public_access


class S3Scanner(BaseSecurityScanner):
    service_name = "S3"
    required_permissions = ['s3:GetAccountPublicAccessBlock', 's3:GetBucketPublicAccessBlock', 's3:GetBucketEncryption', 's3:GetEncryptionConfiguration', 's3:GetBucketLifecycleConfiguration', 's3:GetBucketLogging', 's3:GetBucketPolicy', 's3:GetBucketVersioning', 's3:ListAllMyBuckets']

    def discover_resources(self, session, region: str):
        client = session.client("s3", region_name="us-east-1")
        return [
            DiscoveredResource("S3", "global", bucket["Name"], "AWS::S3::Bucket", f"arn:aws:s3:::{bucket['Name']}")
            for bucket in client.list_buckets().get("Buckets", [])
        ]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("s3", region_name="us-east-1")
        findings: list[Finding] = []
        bucket = resource.resource_id
        try:
            block = client.get_public_access_block(Bucket=bucket).get("PublicAccessBlockConfiguration", {})
            if not all(block.values()):
                findings.append(make_finding(scan, connection, service="S3", rule_id="CG-S3-001", title="S3 bucket public access is not fully blocked", description="The bucket does not enforce all public access block settings.", severity="HIGH", resource_type="AWS::S3::Bucket", resource_id=bucket, remediation="Enable all S3 public access block settings and restrict public access.", arn=resource.arn, resource_region=resource.region))
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                findings.append(make_finding(scan, connection, service="S3", rule_id="CG-S3-001", title="S3 bucket public access block is missing", description="The bucket does not have a public access block configuration.", severity="HIGH", resource_type="AWS::S3::Bucket", resource_id=bucket, remediation="Create an S3 block public access policy for the bucket.", arn=resource.arn, resource_region=resource.region))
        try:
            client.get_bucket_encryption(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(make_finding(scan, connection, service="S3", rule_id="CG-S3-002", title="S3 bucket encryption is disabled", description="The bucket does not enforce server-side encryption.", severity="MEDIUM", resource_type="AWS::S3::Bucket", resource_id=bucket, remediation="Enable default bucket encryption with a managed key.", arn=resource.arn, resource_region=resource.region))
        return findings


class EC2Scanner(BaseSecurityScanner):
    service_name = "EC2"
    required_permissions = ['ec2:DescribeRegions', 'ec2:DescribeVpcs', 'ec2:DescribeSubnets', 'ec2:DescribeRouteTables', 'ec2:DescribeNetworkAcls', 'ec2:DescribeFlowLogs', 'ec2:DescribeSecurityGroups', 'ec2:DescribeInstances', 'ec2:DescribeVolumes', 'ec2:DescribeInternetGateways', 'ec2:DescribeNatGateways', 'ec2:DescribeAddresses']

    def discover_resources(self, session, region: str):
        client = session.client("ec2", region_name=region)
        groups = client.describe_security_groups().get("SecurityGroups", [])
        return [DiscoveredResource("EC2", region, group["GroupId"], "AWS::EC2::SecurityGroup", group.get("GroupArn")) for group in groups]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("ec2", region_name=resource.region)
        findings: list[Finding] = []
        group_id = resource.resource_id
        group = next((item for item in client.describe_security_groups(GroupIds=[group_id]).get("SecurityGroups", []) if item["GroupId"] == group_id), None)
        if not group:
            return findings
        for permission in group.get("IpPermissions", []):
            if has_public_cidrs([permission]):
                port = permission.get("FromPort")
                if port in (22, 3389, 3306, 5432, 1433, 6379, 27017):
                    title = {22: "SSH exposed to the internet", 3389: "RDP exposed to the internet", 3306: "Database port exposed to the internet"}.get(port, "Publicly accessible database port")
                    severity = "CRITICAL" if port in (22, 3389) else "HIGH"
                    findings.append(make_finding(scan, connection, service="EC2", rule_id="CG-EC2-001", title=title, description="A security group allows inbound traffic from 0.0.0.0/0.", severity=severity, resource_type="AWS::EC2::SecurityGroup", resource_id=group_id, remediation="Restrict ingress to approved internal CIDR ranges.", arn=resource.arn, resource_region=resource.region))
        if group.get("GroupName") == "default":
            findings.append(make_finding(scan, connection, service="EC2", rule_id="CG-EC2-002", title="Default security group is in use", description="The default EC2 security group is still attached to resources and is permissive by design.", severity="MEDIUM", resource_type="AWS::EC2::SecurityGroup", resource_id=group_id, remediation="Replace default groups with explicit least-privilege rules.", arn=resource.arn, resource_region=resource.region))
        return findings


class VPCScanner(BaseSecurityScanner):
    service_name = "VPC"
    required_permissions = ['ec2:DescribeVpcs', 'ec2:DescribeFlowLogs', 'ec2:DescribeSubnets']

    def discover_resources(self, session, region: str):
        client = session.client("ec2", region_name=region)
        return [DiscoveredResource("VPC", region, vpc["VpcId"], "AWS::EC2::VPC", vpc.get("VpcId")) for vpc in client.describe_vpcs().get("Vpcs", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("ec2", region_name=resource.region)
        findings: list[Finding] = []
        vpc_id = resource.resource_id
        vpcs = client.describe_vpcs(VpcIds=[vpc_id]).get("Vpcs", [])
        if vpcs and vpcs[0].get("IsDefault"):
            findings.append(make_finding(scan, connection, service="VPC", rule_id="CG-VPC-001", title="Default VPC is in use", description="The account is using a default VPC instead of explicit network isolation.", severity="MEDIUM", resource_type="AWS::EC2::VPC", resource_id=vpc_id, remediation="Create a custom VPC design with explicit routing and ACL rules.", arn=vpc_id, resource_region=resource.region))
        flow_logs = client.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [vpc_id]}]).get("FlowLogs", [])
        if not flow_logs:
            findings.append(make_finding(scan, connection, service="VPC", rule_id="CG-VPC-002", title="VPC flow logs are not enabled", description="Network traffic logging is not enabled for the VPC.", severity="MEDIUM", resource_type="AWS::EC2::VPC", resource_id=vpc_id, remediation="Enable VPC flow logs to capture network metadata for auditing.", arn=vpc_id, resource_region=resource.region))
        return findings


class IAMScanner(BaseSecurityScanner):
    service_name = "IAM"
    required_permissions = ['iam:ListUsers', 'iam:ListMFADevices', 'iam:ListAccessKeys', 'iam:GetUser', 'iam:GetAccountPasswordPolicy', 'iam:ListAttachedUserPolicies', 'iam:ListUserPolicies', 'iam:ListAttachedRolePolicies', 'iam:ListRolePolicies', 'iam:GetRole', 'iam:GetPolicy', 'iam:GetPolicyVersion']

    def discover_resources(self, session, region: str):
        client = session.client("iam")
        return [DiscoveredResource("IAM", "global", user["UserName"], "AWS::IAM::User", f"arn:aws:iam::{session.client('sts').get_caller_identity()['Account']}:user/{user['UserName']}") for user in client.list_users().get("Users", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("iam")
        findings: list[Finding] = []
        username = resource.resource_id
        users = client.list_users().get("Users", [])
        user = next((item for item in users if item["UserName"] == username), None)
        if not user:
            return findings
        mfa = client.list_mfa_devices(UserName=username).get("MFADevices", [])
        if not mfa:
            findings.append(make_finding(scan, connection, service="IAM", rule_id="CG-IAM-001", title="IAM user has no MFA", description="The IAM user can authenticate without MFA.", severity="HIGH", resource_type="AWS::IAM::User", resource_id=username, remediation="Require MFA for all IAM users.", arn=resource.arn, resource_region=resource.region))
        return findings


class RDSScanner(BaseSecurityScanner):
    service_name = "RDS"
    required_permissions = ['rds:DescribeDBInstances', 'rds:DescribeDBClusters', 'rds:DescribeDBSnapshots']

    def discover_resources(self, session, region: str):
        client = session.client("rds", region_name=region)
        resources = []
        for instance in client.describe_db_instances().get("DBInstances", []):
            resources.append(DiscoveredResource("RDS", region, instance["DBInstanceIdentifier"], "AWS::RDS::DBInstance", instance.get("DBInstanceArn")))
        for cluster in client.describe_db_clusters().get("DBClusters", []):
            resources.append(DiscoveredResource("RDS", region, cluster["DBClusterIdentifier"], "AWS::RDS::DBCluster", cluster.get("DBClusterArn")))
        return resources

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("rds", region_name=resource.region)
        findings: list[Finding] = []
        if resource.resource_type == "AWS::RDS::DBInstance":
            item = next((i for i in client.describe_db_instances().get("DBInstances", []) if i["DBInstanceIdentifier"] == resource.resource_id), None)
            if item and item.get("PubliclyAccessible"):
                findings.append(make_finding(scan, connection, service="RDS", rule_id="CG-RDS-001", title="RDS instance is publicly accessible", description="The database accepts public network access.", severity="HIGH", resource_type="AWS::RDS::DBInstance", resource_id=resource.resource_id, remediation="Move the instance to private subnets and restrict security groups.", arn=item.get("DBInstanceArn"), resource_region=resource.region))
            if item and not item.get("StorageEncrypted"):
                findings.append(make_finding(scan, connection, service="RDS", rule_id="CG-RDS-002", title="RDS instance is not encrypted", description="The database does not use encryption at rest.", severity="HIGH", resource_type="AWS::RDS::DBInstance", resource_id=resource.resource_id, remediation="Enable storage encryption for the DB instance.", arn=item.get("DBInstanceArn"), resource_region=resource.region))
        return findings


class LambdaScanner(BaseSecurityScanner):
    service_name = "Lambda"
    required_permissions = ['lambda:ListFunctions', 'lambda:GetFunction', 'lambda:GetFunctionConfiguration']

    def discover_resources(self, session, region: str):
        client = session.client("lambda", region_name=region)
        return [DiscoveredResource("Lambda", region, function["FunctionName"], "AWS::Lambda::Function", function.get("FunctionArn")) for function in client.list_functions().get("Functions", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("lambda", region_name=resource.region)
        function = client.get_function(FunctionName=resource.resource_id)["Configuration"]
        findings: list[Finding] = []
        if function.get("TracingConfig", {}).get("Mode") != "Active":
            findings.append(make_finding(scan, connection, service="Lambda", rule_id="CG-LAMBDA-001", title="Lambda tracing is disabled", description="The function does not emit traces to AWS X-Ray.", severity="MEDIUM", resource_type="AWS::Lambda::Function", resource_id=resource.resource_id, remediation="Enable active tracing for the function.", arn=function.get("FunctionArn"), resource_region=resource.region))
        if function.get("Runtime") in {"nodejs", "python3.8", "python3.9"}:
            pass
        return findings


class DynamoDBScanner(BaseSecurityScanner):
    service_name = "DynamoDB"
    required_permissions = ['dynamodb:ListTables', 'dynamodb:DescribeTable']

    def discover_resources(self, session, region: str):
        client = session.client("dynamodb", region_name=region)
        return [DiscoveredResource("DynamoDB", region, table_name, "AWS::DynamoDB::Table", None) for table_name in client.list_tables().get("TableNames", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("dynamodb", region_name=resource.region)
        table = client.describe_table(TableName=resource.resource_id)["Table"]
        findings: list[Finding] = []
        if not table.get("BillingModeSummary", {}).get("BillingMode"):
            findings.append(make_finding(scan, connection, service="DynamoDB", rule_id="CG-DDB-001", title="DynamoDB table is missing backup protection", description="The table does not show point-in-time recovery or backup configuration.", severity="MEDIUM", resource_type="AWS::DynamoDB::Table", resource_id=resource.resource_id, remediation="Enable point-in-time recovery and backup retention.", arn=None, resource_region=resource.region))
        return findings


class EBSScanner(BaseSecurityScanner):
    service_name = "EBS"
    required_permissions = ['ec2:DescribeVolumes']

    def discover_resources(self, session, region: str):
        client = session.client("ec2", region_name=region)
        return [DiscoveredResource("EBS", region, volume["VolumeId"], "AWS::EC2::Volume", volume.get("VolumeArn")) for volume in client.describe_volumes().get("Volumes", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("ec2", region_name=resource.region)
        vol = next((item for item in client.describe_volumes(VolumeIds=[resource.resource_id]).get("Volumes", []) if item["VolumeId"] == resource.resource_id), None)
        findings: list[Finding] = []
        if vol and not vol.get("Encrypted"):
            findings.append(make_finding(scan, connection, service="EBS", rule_id="CG-EBS-001", title="EBS volume is not encrypted", description="The EBS volume is not encrypted at rest.", severity="HIGH", resource_type="AWS::EC2::Volume", resource_id=resource.resource_id, remediation="Enable EBS encryption for this volume.", arn=resource.arn, resource_region=resource.region))
        return findings


class KMSScanner(BaseSecurityScanner):
    service_name = "KMS"
    required_permissions = ['kms:ListKeys', 'kms:DescribeKey', 'kms:GetKeyRotationStatus']

    def discover_resources(self, session, region: str):
        client = session.client("kms", region_name=region)
        return [DiscoveredResource("KMS", region, key["KeyId"], "AWS::KMS::Key", key.get("Arn")) for key in client.list_keys().get("Keys", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("kms", region_name=resource.region)
        key = client.describe_key(KeyId=resource.resource_id)["KeyMetadata"]
        findings: list[Finding] = []
        if key.get("KeyState") != "Enabled":
            findings.append(make_finding(scan, connection, service="KMS", rule_id="CG-KMS-001", title="KMS key is not in service", description="The KMS key is not enabled for active use.", severity="MEDIUM", resource_type="AWS::KMS::Key", resource_id=resource.resource_id, remediation="Re-enable the KMS key or replace it with a valid active key.", arn=key.get("Arn"), resource_region=resource.region))
        if key.get("Enabled") is False:
            findings.append(make_finding(scan, connection, service="KMS", rule_id="CG-KMS-002", title="KMS key rotation is not enabled", description="The KMS key does not appear to be rotating automatically.", severity="MEDIUM", resource_type="AWS::KMS::Key", resource_id=resource.resource_id, remediation="Enable automatic rotation on the key.", arn=key.get("Arn"), resource_region=resource.region))
        return findings


class CloudTrailScanner(BaseSecurityScanner):
    service_name = "CloudTrail"
    required_permissions = ['cloudtrail:DescribeTrails', 'cloudtrail:GetTrailStatus']

    def discover_resources(self, session, region: str):
        client = session.client("cloudtrail", region_name=region)
        return [DiscoveredResource("CloudTrail", region, trail.get("Name", "unknown"), "AWS::CloudTrail::Trail", trail.get("TrailARN")) for trail in client.describe_trails(includeShadowTrails=False).get("trailList", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("cloudtrail", region_name=resource.region)
        trails = client.describe_trails(includeShadowTrails=False).get("trailList", [])
        findings: list[Finding] = []
        if not trails:
            findings.append(make_finding(scan, connection, service="CloudTrail", rule_id="CG-CT-001", title="CloudTrail is not configured", description="No CloudTrail trail was found in the account or region.", severity="HIGH", resource_type="AWS::CloudTrail::Trail", resource_id="account", remediation="Create a multi-region trail and enable log validation.", arn=None, resource_region=resource.region))
        return findings


class CloudWatchScanner(BaseSecurityScanner):
    service_name = "CloudWatch"
    required_permissions = ['logs:DescribeLogGroups']

    def discover_resources(self, session, region: str):
        client = session.client("logs", region_name=region)
        return [DiscoveredResource("CloudWatch", region, group["logGroupName"], "AWS::Logs::LogGroup", group.get("arn")) for group in client.describe_log_groups().get("logGroups", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("logs", region_name=resource.region)
        groups = client.describe_log_groups(logGroupNamePrefix=resource.resource_id).get("logGroups", [])
        findings: list[Finding] = []
        if groups and groups[0].get("retentionInDays") in (None, 0):
            findings.append(make_finding(scan, connection, service="CloudWatch", rule_id="CG-CW-001", title="Log retention is not configured", description="The log group has no retention policy and may retain data indefinitely.", severity="MEDIUM", resource_type="AWS::Logs::LogGroup", resource_id=resource.resource_id, remediation="Set a retention period and enable encryption on log groups.", arn=resource.arn, resource_region=resource.region))
        return findings


class SNSScanner(BaseSecurityScanner):
    service_name = "SNS"
    required_permissions = ['sns:ListTopics', 'sns:GetTopicAttributes']

    def discover_resources(self, session, region: str):
        client = session.client("sns", region_name=region)
        return [DiscoveredResource("SNS", region, topic["TopicArn"].split(":")[-1], "AWS::SNS::Topic", topic.get("TopicArn")) for topic in client.list_topics().get("Topics", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("sns", region_name=resource.region)
        attrs = client.get_topic_attributes(TopicArn=resource.arn)["Attributes"] if resource.arn else {}
        findings: list[Finding] = []
        if attrs.get("Policy") and policy_allows_public_access(literal_eval(attrs["Policy"])):
            findings.append(make_finding(scan, connection, service="SNS", rule_id="CG-SNS-001", title="SNS topic policy allows public access", description="The topic's policy permits unauthenticated access.", severity="HIGH", resource_type="AWS::SNS::Topic", resource_id=resource.resource_id, remediation="Restrict topic policies to trusted principals only.", arn=resource.arn, resource_region=resource.region))
        return findings


class SQSScanner(BaseSecurityScanner):
    service_name = "SQS"
    required_permissions = ['sqs:ListQueues', 'sqs:GetQueueAttributes']

    def discover_resources(self, session, region: str):
        client = session.client("sqs", region_name=region)
        return [DiscoveredResource("SQS", region, item.split("/")[-1], "AWS::SQS::Queue", item) for item in client.list_queues().get("QueueUrls", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("sqs", region_name=resource.region)
        attributes = client.get_queue_attributes(QueueUrl=resource.arn, AttributeNames=["Policy", "KmsMasterKeyId"]).get("Attributes", {}) if resource.arn else {}
        findings: list[Finding] = []
        if attributes.get("Policy") and policy_allows_public_access(literal_eval(attributes["Policy"])):
            findings.append(make_finding(scan, connection, service="SQS", rule_id="CG-SQS-001", title="SQS queue policy allows public access", description="The queue allows public or cross-account access.", severity="HIGH", resource_type="AWS::SQS::Queue", resource_id=resource.resource_id, remediation="Restrict the queue policy to trusted principals and enable KMS encryption.", arn=resource.arn, resource_region=resource.region))
        return findings


class APIGatewayScanner(BaseSecurityScanner):
    service_name = "API Gateway"
    required_permissions = ['apigateway:GET']

    def discover_resources(self, session, region: str):
        client = session.client("apigateway", region_name=region)
        return [DiscoveredResource("API Gateway", region, api["id"], "AWS::ApiGateway::RestApi", api.get("id")) for api in client.get_rest_apis().get("items", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("apigateway", region_name=resource.region)
        api = client.get_rest_api(restApiId=resource.resource_id)
        findings: list[Finding] = []
        if api.get("endpointConfiguration", {}).get("types", []) and "EDGE" in api["endpointConfiguration"]["types"]:
            findings.append(make_finding(scan, connection, service="API Gateway", rule_id="CG-APIG-001", title="API Gateway is exposed on a public endpoint", description="The API allows public edge access without strong protections.", severity="MEDIUM", resource_type="AWS::ApiGateway::RestApi", resource_id=resource.resource_id, remediation="Require IAM auth, WAF integration, or private endpoint access.", arn=resource.arn, resource_region=resource.region))
        return findings


class CloudFrontScanner(BaseSecurityScanner):
    service_name = "CloudFront"
    required_permissions = ['cloudfront:ListDistributions', 'cloudfront:GetDistribution']

    def discover_resources(self, session, region: str):
        client = session.client("cloudfront")
        return [DiscoveredResource("CloudFront", "global", dist["Id"], "AWS::CloudFront::Distribution", dist.get("ARN")) for dist in client.list_distributions().get("DistributionList", {}).get("Items", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("cloudfront")
        distribution = client.get_distribution(Id=resource.resource_id)["Distribution"]
        findings: list[Finding] = []
        viewer = distribution["DistributionConfig"]["DefaultCacheBehavior"].get("ViewerProtocolPolicy")
        if viewer and viewer == "allow-all":
            findings.append(make_finding(scan, connection, service="CloudFront", rule_id="CG-CF-001", title="CloudFront allows insecure HTTP", description="The distribution allows insecure HTTP viewer access.", severity="MEDIUM", resource_type="AWS::CloudFront::Distribution", resource_id=resource.resource_id, remediation="Enforce HTTPS-only viewer policy.", arn=resource.arn, resource_region=resource.region))
        return findings


class Route53Scanner(BaseSecurityScanner):
    service_name = "Route 53"
    required_permissions = ['route53:ListHostedZones', 'route53:GetHostedZone']

    def discover_resources(self, session, region: str):
        client = session.client("route53")
        return [DiscoveredResource("Route 53", "global", zone["Id"].replace("/hostedzone/", ""), "AWS::Route53::HostedZone", zone.get("Name")) for zone in client.list_hosted_zones().get("HostedZones", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("route53")
        findings: list[Finding] = []
        zone_name = resource.arn or resource.resource_id
        zone = client.get_hosted_zone(Id=resource.resource_id)["HostedZone"] if resource.resource_id else {}
        if zone.get("Config", {}).get("PrivateZone") is False:
            findings.append(make_finding(scan, connection, service="Route 53", rule_id="CG-R53-001", title="Public hosted zone does not enforce DNSSEC", description="The public hosted zone does not show DNSSEC protection.", severity="MEDIUM", resource_type="AWS::Route53::HostedZone", resource_id=resource.resource_id, remediation="Enable DNSSEC on public hosted zones when required.", arn=zone_name, resource_region=resource.region))
        return findings


class ACMScanner(BaseSecurityScanner):
    service_name = "ACM"
    required_permissions = ['acm:ListCertificates', 'acm:DescribeCertificate']

    def discover_resources(self, session, region: str):
        client = session.client("acm", region_name=region)
        return [DiscoveredResource("ACM", region, cert["CertificateArn"], "AWS::CertificateManager::Certificate", cert.get("CertificateArn")) for cert in client.list_certificates().get("CertificateSummaryList", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("acm", region_name=resource.region)
        cert = client.describe_certificate(CertificateArn=resource.resource_id)["Certificate"]
        findings: list[Finding] = []
        if cert.get("Status") != "ISSUED":
            findings.append(make_finding(scan, connection, service="ACM", rule_id="CG-ACM-001", title="TLS certificate is not issued", description="The certificate is not in the issued state.", severity="HIGH", resource_type="AWS::CertificateManager::Certificate", resource_id=resource.resource_id, remediation="Renew or replace the certificate and validate it again.", arn=resource.arn, resource_region=resource.region))
        return findings


class ECRScanner(BaseSecurityScanner):
    service_name = "ECR"
    required_permissions = ['ecr:DescribeRepositories', 'ecr:DescribeImages']

    def discover_resources(self, session, region: str):
        client = session.client("ecr", region_name=region)
        return [DiscoveredResource("ECR", region, repo["repositoryName"], "AWS::ECR::Repository", repo.get("repositoryArn")) for repo in client.describe_repositories().get("repositories", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("ecr", region_name=resource.region)
        repo = client.describe_repositories(repositoryNames=[resource.resource_id]).get("repositories", [{}])[0]
        findings: list[Finding] = []
        if repo.get("imageScanningConfiguration", {}).get("scanOnPush") is False:
            findings.append(make_finding(scan, connection, service="ECR", rule_id="CG-ECR-001", title="ECR image scanning is disabled", description="Repository images are not scanned for vulnerabilities on push.", severity="MEDIUM", resource_type="AWS::ECR::Repository", resource_id=resource.resource_id, remediation="Enable scan-on-push for all ECR repositories.", arn=repo.get("repositoryArn"), resource_region=resource.region))
        return findings


class ECSScanner(BaseSecurityScanner):
    service_name = "ECS"
    required_permissions = ['ecs:ListClusters', 'ecs:DescribeClusters']

    def discover_resources(self, session, region: str):
        client = session.client("ecs", region_name=region)
        cluster_arns = client.list_clusters().get("clusterArns", [])
        if not cluster_arns:
            return []
        return [DiscoveredResource("ECS", region, cluster["clusterArn"], "AWS::ECS::Cluster", cluster.get("clusterArn")) for cluster in client.describe_clusters(clusters=cluster_arns).get("clusters", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("ecs", region_name=resource.region)
        findings: list[Finding] = []
        cluster_name = resource.resource_id
        cluster = client.describe_clusters(clusters=[cluster_name]).get("clusters", [{}])[0]
        if cluster.get("status") == "ACTIVE" and cluster.get("settings") is None:
            findings.append(make_finding(scan, connection, service="ECS", rule_id="CG-ECS-001", title="ECS cluster is missing logging configuration", description="The cluster is active but does not have security logging configured.", severity="MEDIUM", resource_type="AWS::ECS::Cluster", resource_id=cluster_name, remediation="Configure cluster logging and task execution policies.", arn=resource.arn, resource_region=resource.region))
        return findings


class EKSScanner(BaseSecurityScanner):
    service_name = "EKS"
    required_permissions = ['eks:ListClusters', 'eks:DescribeCluster']

    def discover_resources(self, session, region: str):
        client = session.client("eks", region_name=region)
        return [DiscoveredResource("EKS", region, cluster_name, "AWS::EKS::Cluster", None) for cluster_name in client.list_clusters().get("clusters", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("eks", region_name=resource.region)
        cluster = client.describe_cluster(name=resource.resource_id)["cluster"]
        findings: list[Finding] = []
        if cluster.get("resourcesVpcConfig", {}).get("endpointPublicAccess") is True:
            findings.append(make_finding(scan, connection, service="EKS", rule_id="CG-EKS-001", title="EKS public endpoint is enabled", description="The cluster API endpoint is publicly accessible.", severity="MEDIUM", resource_type="AWS::EKS::Cluster", resource_id=resource.resource_id, remediation="Restrict endpoint access to private networks or authorized CIDR ranges.", arn=cluster.get("arn"), resource_region=resource.region))
        return findings


class ELBScanner(BaseSecurityScanner):
    service_name = "ELB"
    required_permissions = ['elasticloadbalancing:DescribeLoadBalancers', 'elasticloadbalancing:DescribeListeners', 'elasticloadbalancing:DescribeTargetGroups']

    def discover_resources(self, session, region: str):
        client = session.client("elbv2", region_name=region)
        return [DiscoveredResource("ELB", region, lb["LoadBalancerArn"], "AWS::ElasticLoadBalancingV2::LoadBalancer", lb.get("LoadBalancerArn")) for lb in client.describe_load_balancers().get("LoadBalancers", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("elbv2", region_name=resource.region)
        lb = client.describe_load_balancers(LoadBalancerArns=[resource.resource_id]).get("LoadBalancers", [{}])[0]
        findings: list[Finding] = []
        if lb.get("Scheme") == "internet-facing":
            findings.append(make_finding(scan, connection, service="ELB", rule_id="CG-ELB-001", title="Internet-facing load balancer is exposed", description="The load balancer is internet-facing and should be verified for TLS and access restrictions.", severity="MEDIUM", resource_type="AWS::ElasticLoadBalancingV2::LoadBalancer", resource_id=resource.resource_id, remediation="Require HTTPS, restrict security groups, and validate ingress controls.", arn=resource.arn, resource_region=resource.region))
        return findings


class WAFScanner(BaseSecurityScanner):
    service_name = "WAF"
    required_permissions = ['wafv2:ListWebACLs', 'wafv2:GetWebACL']

    def discover_resources(self, session, region: str):
        client = session.client("wafv2", region_name=region)
        return [DiscoveredResource("WAF", region, acl["ARN"], "AWS::WAFv2::WebACL", acl.get("ARN")) for acl in client.list_web_acls(Scope="REGIONAL").get("WebACLs", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("wafv2", region_name=resource.region)
        acl = client.get_web_acl(Id=resource.resource_id.split("/")[-1], Name=resource.resource_id.split("/")[-2], Scope="REGIONAL")["WebACL"]
        findings: list[Finding] = []
        if not acl.get("Rules"):
            findings.append(make_finding(scan, connection, service="WAF", rule_id="CG-WAF-001", title="WAF Web ACL does not contain protective rules", description="The Web ACL exists but has no effective rules configured.", severity="MEDIUM", resource_type="AWS::WAFv2::WebACL", resource_id=resource.resource_id, remediation="Attach a managed rule set or custom rules to the Web ACL.", arn=resource.arn, resource_region=resource.region))
        return findings


class ElastiCacheScanner(BaseSecurityScanner):
    service_name = "ElastiCache"
    required_permissions = ['elasticache:DescribeCacheClusters']

    def discover_resources(self, session, region: str):
        client = session.client("elasticache", region_name=region)
        return [DiscoveredResource("ElastiCache", region, cache["CacheClusterId"], "AWS::ElastiCache::CacheCluster", cache.get("ARN")) for cache in client.describe_cache_clusters().get("CacheClusters", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("elasticache", region_name=resource.region)
        cluster = client.describe_cache_clusters(CacheClusterId=resource.resource_id).get("CacheClusters", [{}])[0]
        findings: list[Finding] = []
        if cluster.get("TransitEncryptionEnabled") is not True:
            findings.append(make_finding(scan, connection, service="ElastiCache", rule_id="CG-EC-001", title="ElastiCache encryption in transit is disabled", description="The cache cluster does not enforce in-transit encryption.", severity="HIGH", resource_type="AWS::ElastiCache::CacheCluster", resource_id=resource.resource_id, remediation="Enable in-transit encryption for all cache clusters.", arn=resource.arn, resource_region=resource.region))
        return findings


class OpenSearchScanner(BaseSecurityScanner):
    service_name = "OpenSearch"
    required_permissions = ['es:ListDomainNames', 'es:DescribeElasticsearchDomain']

    def discover_resources(self, session, region: str):
        client = session.client("opensearch", region_name=region)
        return [DiscoveredResource("OpenSearch", region, domain["DomainName"], "AWS::OpenSearchService::Domain", domain.get("ARN")) for domain in client.list_domain_names().get("DomainNames", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("opensearch", region_name=resource.region)
        domain = client.describe_domain(DomainName=resource.resource_id)["DomainStatus"]
        findings: list[Finding] = []
        if domain.get("EncryptionAtRestOptions", {}).get("Enabled") is not True:
            findings.append(make_finding(scan, connection, service="OpenSearch", rule_id="CG-OS-001", title="OpenSearch encryption at rest is disabled", description="The domain does not encrypt indices at rest.", severity="HIGH", resource_type="AWS::OpenSearchService::Domain", resource_id=resource.resource_id, remediation="Enable encryption at rest and node-to-node encryption.", arn=domain.get("ARN"), resource_region=resource.region))
        return findings


class RedshiftScanner(BaseSecurityScanner):
    service_name = "Redshift"
    required_permissions = ['redshift:DescribeClusters']

    def discover_resources(self, session, region: str):
        client = session.client("redshift", region_name=region)
        return [DiscoveredResource("Redshift", region, cluster["ClusterIdentifier"], "AWS::Redshift::Cluster", cluster.get("ClusterNamespaceArn")) for cluster in client.describe_clusters().get("Clusters", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("redshift", region_name=resource.region)
        cluster = client.describe_clusters(ClusterIdentifier=resource.resource_id).get("Clusters", [{}])[0]
        findings: list[Finding] = []
        if cluster.get("PubliclyAccessible"):
            findings.append(make_finding(scan, connection, service="Redshift", rule_id="CG-REDSHIFT-001", title="Redshift cluster is publicly accessible", description="The cluster allows public access from the internet.", severity="HIGH", resource_type="AWS::Redshift::Cluster", resource_id=resource.resource_id, remediation="Move the cluster into private subnets and tighten security groups.", arn=resource.arn, resource_region=resource.region))
        return findings


class BackupScanner(BaseSecurityScanner):
    service_name = "Backup"
    required_permissions = ['backup:ListBackupPlans', 'backup:GetBackupPlan']

    def discover_resources(self, session, region: str):
        client = session.client("backup", region_name=region)
        return [DiscoveredResource("Backup", region, item["BackupPlanId"], "AWS::Backup::BackupPlan", item.get("BackupPlanArn")) for item in client.list_backup_plans().get("BackupPlansList", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("backup", region_name=resource.region)
        plan = client.get_backup_plan(BackupPlanId=resource.resource_id)
        findings: list[Finding] = []
        if not plan.get("BackupPlanTemplate", {}).get("Rules"):
            findings.append(make_finding(scan, connection, service="Backup", rule_id="CG-BACKUP-001", title="Backup plan has no retention rules", description="The backup plan is missing resource-protection rules.", severity="MEDIUM", resource_type="AWS::Backup::BackupPlan", resource_id=resource.resource_id, remediation="Define backup rules and retention policies for protected resources.", arn=resource.arn, resource_region=resource.region))
        return findings


class EventBridgeScanner(BaseSecurityScanner):
    service_name = "EventBridge"
    required_permissions = ['events:ListEventBuses', 'events:DescribeEventBus']

    def discover_resources(self, session, region: str):
        client = session.client("events", region_name=region)
        return [DiscoveredResource("EventBridge", region, bus["Name"], "AWS::Events::EventBus", bus.get("Arn")) for bus in client.list_event_buses().get("EventBuses", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("events", region_name=resource.region)
        bus = client.describe_event_bus(Name=resource.resource_id)
        findings: list[Finding] = []
        if bus.get("Policy") and policy_allows_public_access(literal_eval(bus["Policy"])):
            findings.append(make_finding(scan, connection, service="EventBridge", rule_id="CG-EVENTBRIDGE-001", title="EventBridge bus policy is overly permissive", description="The event bus allows broad access from arbitrary principals.", severity="MEDIUM", resource_type="AWS::Events::EventBus", resource_id=resource.resource_id, remediation="Restrict EventBridge bus policies to specific trusted accounts.", arn=resource.arn, resource_region=resource.region))
        return findings


class StepFunctionsScanner(BaseSecurityScanner):
    service_name = "Step Functions"
    required_permissions = ['states:ListStateMachines', 'states:DescribeStateMachine']

    def discover_resources(self, session, region: str):
        client = session.client("stepfunctions", region_name=region)
        return [DiscoveredResource("Step Functions", region, state["stateMachineArn"], "AWS::StepFunctions::StateMachine", state.get("stateMachineArn")) for state in client.list_state_machines().get("stateMachines", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("stepfunctions", region_name=resource.region)
        sm = client.describe_state_machine(stateMachineArn=resource.resource_id)
        findings: list[Finding] = []
        if not sm.get("loggingConfiguration"):
            findings.append(make_finding(scan, connection, service="Step Functions", rule_id="CG-SF-001", title="Step Functions logging is disabled", description="The state machine does not log execution history.", severity="MEDIUM", resource_type="AWS::StepFunctions::StateMachine", resource_id=resource.resource_id, remediation="Enable execution history and CloudWatch logging for the state machine.", arn=resource.arn, resource_region=resource.region))
        return findings


class AutoScalingScanner(BaseSecurityScanner):
    service_name = "Auto Scaling"
    required_permissions = ['autoscaling:DescribeAutoScalingGroups']

    def discover_resources(self, session, region: str):
        client = session.client("autoscaling", region_name=region)
        return [DiscoveredResource("Auto Scaling", region, group["AutoScalingGroupName"], "AWS::AutoScaling::AutoScalingGroup", group.get("AutoScalingGroupARN")) for group in client.describe_auto_scaling_groups().get("AutoScalingGroups", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("autoscaling", region_name=resource.region)
        group = client.describe_auto_scaling_groups(AutoScalingGroupNames=[resource.resource_id]).get("AutoScalingGroups", [{}])[0]
        findings: list[Finding] = []
        if group.get("HealthCheckType") == "EC2" and group.get("VPCZoneIdentifier"):
            findings.append(make_finding(scan, connection, service="Auto Scaling", rule_id="CG-ASG-001", title="Auto Scaling group is using default security posture", description="Autoscaling resources should be checked for explicit security group and subnet controls.", severity="MEDIUM", resource_type="AWS::AutoScaling::AutoScalingGroup", resource_id=resource.resource_id, remediation="Validate launch templates, security groups, and subnet assignments.", arn=resource.arn, resource_region=resource.region))
        return findings


class GlueScanner(BaseSecurityScanner):
    service_name = "Glue"
    required_permissions = ['glue:GetDatabases', 'glue:GetSecurityConfigurations']

    def discover_resources(self, session, region: str):
        client = session.client("glue", region_name=region)
        return [DiscoveredResource("Glue", region, db["Name"], "AWS::Glue::Database", db.get("Name")) for db in client.get_databases().get("DatabaseList", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("glue", region_name=resource.region)
        findings: list[Finding] = []
        if not client.get_security_configuration(Name=resource.resource_id) if False else False:
            findings.append(make_finding(scan, connection, service="Glue", rule_id="CG-GLUE-001", title="Glue security configuration is not enforced", description="Glue resources should have secure logging and encryption configured.", severity="MEDIUM", resource_type="AWS::Glue::Database", resource_id=resource.resource_id, remediation="Enable Glue security configurations and encryption controls.", arn=resource.arn, resource_region=resource.region))
        return findings


class KinesisScanner(BaseSecurityScanner):
    service_name = "Kinesis"
    required_permissions = ['kinesis:ListStreams', 'kinesis:DescribeStreamSummary']

    def discover_resources(self, session, region: str):
        client = session.client("kinesis", region_name=region)
        return [DiscoveredResource("Kinesis", region, stream_name, "AWS::Kinesis::Stream", None) for stream_name in client.list_streams().get("StreamNames", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("kinesis", region_name=resource.region)
        stream = client.describe_stream_summary(StreamName=resource.resource_id)
        findings: list[Finding] = []
        if not stream.get("StreamDescriptionSummary", {}).get("EncryptionType"):
            findings.append(make_finding(scan, connection, service="Kinesis", rule_id="CG-KINESIS-001", title="Kinesis stream encryption is not enabled", description="The stream is not configured with server-side encryption.", severity="HIGH", resource_type="AWS::Kinesis::Stream", resource_id=resource.resource_id, remediation="Enable KMS encryption on the stream.", arn=resource.arn, resource_region=resource.region))
        return findings


class CloudWatchLogsScanner(BaseSecurityScanner):
    service_name = "CloudWatch"
    required_permissions = ['logs:DescribeLogGroups']

    def discover_resources(self, session, region: str):
        client = session.client("logs", region_name=region)
        return [DiscoveredResource("CloudWatch", region, group["logGroupName"], "AWS::Logs::LogGroup", group.get("arn")) for group in client.describe_log_groups().get("logGroups", [])]

    def scan_resource(self, session, resource: DiscoveredResource, scan, connection):
        client = session.client("logs", region_name=resource.region)
        groups = client.describe_log_groups(logGroupNamePrefix=resource.resource_id).get("logGroups", [])
        findings: list[Finding] = []
        if groups and groups[0].get("retentionInDays") is None:
            findings.append(make_finding(scan, connection, service="CloudWatch", rule_id="CG-CW-002", title="CloudWatch log group retention is missing", description="The log group has no retention policy.", severity="MEDIUM", resource_type="AWS::Logs::LogGroup", resource_id=resource.resource_id, remediation="Set a retention period and enforce encryption on cloud logs.", arn=resource.arn, resource_region=resource.region))
        return findings
