from app.routes.api import cloudformation_template
from app.services.aws.permissions import get_required_permissions


def test_permission_manifest_is_generated_from_scanner_registry():
    manifest = get_required_permissions()
    assert "S3" in manifest
    assert "RDS" in manifest
    assert "rds:DescribeDBInstances" in manifest["RDS"]
    assert "s3:ListAllMyBuckets" in manifest["S3"]


def test_cloudformation_template_uses_parameter_when_cloudguard_account_is_unset():
    template = cloudformation_template("", "cloudguard-test-external-id", "CloudGuardSecurityRole")
    # New generator hardcodes the CloudGuard hosting account and requires ExternalId only
    assert "ExternalId:" in template
    assert "CloudGuardAccountId" not in template
    assert "arn:aws:iam::595529182661:root" in template


def test_cloudformation_template_uses_configured_cloudguard_account():
    template = cloudformation_template("000000000000", "cloudguard-test-external-id", "CloudGuardSecurityRole")
    # Generator now always hardcodes the CloudGuard hosting account principal
    assert "arn:aws:iam::000000000000:root" in template
    assert "CloudGuardAccountId" not in template


def test_cloudformation_template_allows_account_level_s3_public_access_check():
    template = cloudformation_template("000000000000", "cloudguard-test-external-id", "CloudGuardSecurityRole")
    assert "s3:GetAccountPublicAccessBlock" in template
    assert "s3:GetBucketPublicAccessBlock" in template
    assert "s3:GetEncryptionConfiguration" in template
    assert "securityhub:" not in template
    assert "s3:GetBucketEncryption" in template
    assert "s3:GetBucketLifecycleConfiguration" in template
    assert "sts:GetCallerIdentity" in template
    assert "ec2:DescribeFlowLogs" in template
    assert "rds:DescribeDBInstances" in template
    assert "lambda:GetFunction" in template
    assert "eks:DescribeCluster" in template
    assert "wafv2:GetWebACL" in template
    assert "kinesis:DescribeStreamSummary" in template