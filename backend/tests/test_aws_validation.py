import pytest
from app.services.scanner import validate_role_arn


def test_role_arn_requires_matching_account_and_role():
    validate_role_arn("arn:aws:iam::000000000000:role/CloudGuardSecurityRole", "000000000000", "CloudGuardSecurityRole")


def test_role_arn_rejects_account_mismatch():
    with pytest.raises(ValueError, match="account"):
        validate_role_arn("arn:aws:iam::999999999999:role/CloudGuardSecurityRole", "000000000000", "CloudGuardSecurityRole")


def test_role_arn_rejects_unexpected_role():
    with pytest.raises(ValueError, match="role name"):
        validate_role_arn("arn:aws:iam::000000000000:role/Admin", "000000000000", "CloudGuardSecurityRole")


def test_assumed_role_identity_uses_sts_session_arn():
    from unittest.mock import patch
    from app.services.scanner import verify_connection

    with patch("app.services.scanner.assumed_session") as assume:
        assume.return_value.client.return_value.get_caller_identity.return_value = {
            "Account": "000000000000",
            "Arn": "arn:aws:sts::000000000000:assumed-role/CloudGuardSecurityRole/cloudguard-scan",
        }
        verify_connection("arn:aws:iam::000000000000:role/CloudGuardSecurityRole", "000000000000", "external-id", "us-east-1")
