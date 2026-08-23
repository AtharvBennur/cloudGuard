import re
import boto3
from botocore.exceptions import BotoCoreError, ClientError
from ..models import Finding

SEVERITY_DEDUCTIONS = {"CRITICAL": 15, "HIGH": 10, "MEDIUM": 5, "LOW": 2}


def assumed_session(role_arn, external_id, region):
    sts = boto3.client("sts", region_name=region)
    response = sts.assume_role(RoleArn=role_arn, RoleSessionName="cloudguard-scan", ExternalId=external_id)
    credentials = response["Credentials"]
    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=region,
    )


def validate_role_arn(role_arn, account_id, expected_role_name):
    match = re.fullmatch(r"^arn:(aws|aws-us-gov|aws-cn):iam::([0-9]{12}):role/([^/]+)$", role_arn or "")
    if not match:
        raise ValueError("Role ARN must be an IAM role ARN")
    if match.group(2) != account_id:
        raise ValueError("The role ARN account does not match the submitted account ID")
    if match.group(3) != expected_role_name:
        raise ValueError(f"The role name must be {expected_role_name}")


def verify_connection(role_arn, account_id, external_id, region, expected_role_name="CloudGuardSecurityRole"):
    validate_role_arn(role_arn, account_id, expected_role_name)
    session = assumed_session(role_arn, external_id, region)
    identity = session.client("sts").get_caller_identity()
    actual = identity["Account"]
    if actual != account_id:
        raise ValueError("The assumed role account does not match the submitted account ID")
    identity_arn = identity.get("Arn", "")
    if not re.fullmatch(rf"arn:(aws|aws-us-gov|aws-cn):sts::[0-9]{{12}}:assumed-role/{re.escape(expected_role_name)}/[^/]+", identity_arn):
        raise ValueError("The assumed identity is not the expected CloudGuard role")
    return session


def finding(scan, connection, rule_id, title, description, severity, service, resource_type, resource_id, remediation, arn=None):
    return Finding(
        organization_id=scan.organization_id, scan_id=scan.id, rule_id=rule_id, title=title,
        description=description, severity=severity, service=service, source="CLOUDGUARD_NATIVE",
        resource_type=resource_type, resource_id=resource_id, resource_arn=arn,
        account_id=connection.account_id, region=connection.region, remediation=remediation,
    )

def run_scan(scan, connection, external_id, update):
    session = verify_connection(connection.role_arn, connection.account_id, external_id, connection.region)
    results = []
    update(20, "Scanning S3")
    s3 = session.client("s3")
    try:
        account_public = session.client("s3control").get_public_access_block(AccountId=connection.account_id)["PublicAccessBlockConfiguration"]
        if not all(account_public.values()):
            results.append(finding(scan, connection, "CG-S3-001", "S3 account public access is not fully blocked", "The account allows one or more public S3 access paths.", "HIGH", "S3", "AWS::S3::Account", "account", "Enable all S3 account-level public access block settings."))
    except ClientError as error:
        if error.response["Error"]["Code"] not in {"NoSuchPublicAccessBlockConfiguration", "NotImplemented"}:
            raise
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            public = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(public.values()):
                results.append(finding(scan, connection, "CG-S3-001", "S3 bucket public access is not fully blocked", "The bucket allows one or more public access paths.", "HIGH", "S3", "AWS::S3::Bucket", name, "Enable all S3 public access block settings."))
        except ClientError as error:
            if error.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                results.append(finding(scan, connection, "CG-S3-001", "S3 bucket public access is not fully blocked", "The bucket has no public access block configuration.", "HIGH", "S3", "AWS::S3::Bucket", name, "Enable all S3 public access block settings."))
            elif error.response["Error"]["Code"] not in {"NoSuchPublicAccessBlockConfiguration"}:
                raise
        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError as error:
            if error.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                results.append(finding(scan, connection, "CG-S3-002", "S3 bucket encryption is disabled", "Data at rest is not configured for server-side encryption.", "MEDIUM", "S3", "AWS::S3::Bucket", name, "Enable default server-side encryption."))
            elif error.response["Error"]["Code"] != "ServerSideEncryptionConfigurationNotFoundError":
                raise
    update(40, "Scanning Security Groups")
    ec2 = session.client("ec2")
    groups = ec2.describe_security_groups().get("SecurityGroups", [])
    for group in groups:
        for permission in group.get("IpPermissions", []):
            ranges = {item.get("CidrIp") for item in permission.get("IpRanges", [])}
            if "0.0.0.0/0" not in ranges:
                continue
            port = permission.get("FromPort")
            if port == 22:
                results.append(finding(scan, connection, "CG-SG-001", "SSH exposed to the internet", "TCP port 22 accepts traffic from 0.0.0.0/0.", "CRITICAL", "EC2", "AWS::EC2::SecurityGroup", group["GroupId"], "Restrict SSH ingress to approved CIDR ranges.", group.get("GroupArn")))
            elif port == 3389:
                results.append(finding(scan, connection, "CG-SG-002", "RDP exposed to the internet", "TCP port 3389 accepts traffic from 0.0.0.0/0.", "CRITICAL", "EC2", "AWS::EC2::SecurityGroup", group["GroupId"], "Restrict RDP ingress to approved CIDR ranges.", group.get("GroupArn")))
            elif port in {3306, 5432, 1433, 6379, 27017}:
                results.append(finding(scan, connection, "CG-SG-003", "Database port exposed to the internet", "A common database port accepts traffic from 0.0.0.0/0.", "HIGH", "EC2", "AWS::EC2::SecurityGroup", group["GroupId"], "Restrict database ingress to private application networks.", group.get("GroupArn")))
    update(60, "Scanning IAM")
    iam = session.client("iam")
    for user in iam.list_users().get("Users", []):
        mfa = iam.list_mfa_devices(UserName=user["UserName"]).get("MFADevices", [])
        if not mfa:
            results.append(finding(scan, connection, "CG-IAM-001", "IAM user has no MFA", "The IAM user can authenticate without multi-factor authentication.", "HIGH", "IAM", "AWS::IAM::User", user["UserName"], "Require MFA and prefer federated access."))
    update(80, "Scanning CloudTrail")
    trails = session.client("cloudtrail").describe_trails(includeShadowTrails=False).get("trailList", [])
    if not trails:
        results.append(finding(scan, connection, "CG-CT-001", "CloudTrail is not configured", "No CloudTrail trail was returned for this account and region.", "HIGH", "CloudTrail", "AWS::CloudTrail::Trail", "account", "Create a multi-region CloudTrail trail with protected log storage."))
    update(100, "Scan completed")
    return results


def score(findings):
    return max(0, 100 - sum(SEVERITY_DEDUCTIONS.get(item.severity, 0) for item in findings))
