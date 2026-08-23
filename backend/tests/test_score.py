from app.services.scanner import score


def test_score_deducts_by_severity():
    class Item:
        def __init__(self, severity): self.severity = severity
    assert score([Item("CRITICAL"), Item("HIGH"), Item("MEDIUM"), Item("LOW")]) == 68


def test_score_never_goes_below_zero():
    class Item:
        severity = "CRITICAL"
    assert score([Item() for _ in range(10)]) == 0


def test_native_findings_are_tagged_with_cloudguard_source():
    from app.models import Finding

    assert "source" in Finding.__table__.columns
    assert Finding.__table__.c.source.default.arg == "CLOUDGUARD_NATIVE"


def test_finding_identity_includes_service_for_deduplication():
    from app.routes.api import finding_identity

    class Item:
        account_id = "123456789012"
        region = "us-east-1"
        service = "S3"
        rule_id = "CG-S3-001"
        resource_id = "cloudguard-test-bucket"

    assert finding_identity(Item()) == (
        "123456789012",
        "us-east-1",
        "S3",
        "CG-S3-001",
        "cloudguard-test-bucket",
    )
