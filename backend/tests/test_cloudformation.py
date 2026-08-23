from app.routes.api import cloudformation_template


def test_cloudformation_template_uses_parameter_when_cloudguard_account_is_unset():
    template = cloudformation_template("", "cloudguard-test-external-id", "CloudGuardSecurityRole")
    assert "REPLACE_WITH_CLOUDGUARD_ACCOUNT_ID" not in template
    assert "CloudGuardAccountId" in template
    assert "!Sub arn:aws:iam::${CloudGuardAccountId}:root" in template


def test_cloudformation_template_uses_configured_cloudguard_account():
    template = cloudformation_template("123456789012", "cloudguard-test-external-id", "CloudGuardSecurityRole")
    assert "arn:aws:iam::123456789012:root" in template
    assert "CloudGuardAccountId" not in template


def test_cloudformation_template_allows_account_level_s3_public_access_check():
    template = cloudformation_template("123456789012", "cloudguard-test-external-id", "CloudGuardSecurityRole")
    assert "s3:GetAccountPublicAccessBlock" in template
    assert "s3:GetBucketPublicAccessBlock" in template
    assert "s3:GetEncryptionConfiguration" in template
    assert "securityhub:" not in template
    assert "s3:GetBucketEncryption" not in template
    assert "s3:GetPublicAccessBlock" not in template