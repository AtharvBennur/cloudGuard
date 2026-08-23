from types import SimpleNamespace
from unittest.mock import patch

from app import create_app
from app.extensions import db
from app.models import AWSConnection, Organization, Scan, ScanCoverage, User
from app.routes.api import execute_scan


class TestConfig:
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SECRET_KEY = "test-secret"
    JWT_SECRET_KEY = "test-jwt-secret"
    CLOUDGUARD_ROLE_NAME = "CloudGuardSecurityRole"


def test_execute_scan_keeps_coverage_state_available_during_progress_updates():
    """A progress commit must not flush expired ScanCoverage.region values."""
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        organization = Organization(id="organization-1", name="Test organization")
        user = User(
            id="user-1",
            organization_id=organization.id,
            email="test@example.com",
            password_hash="not-used-by-this-test",
        )
        connection = AWSConnection(
            id="connection-1",
            organization_id="organization-1",
            created_by=user.id,
            account_id="000000000000",
            role_arn="arn:aws:iam::000000000000:role/CloudGuardSecurityRole",
            region="us-east-1",
            external_id="external-id",
            status="CONNECTED",
        )
        scan = Scan(
            id="scan-1", organization_id="organization-1", connection_id=connection.id
        )
        db.session.add_all([organization, user, connection, scan])
        db.session.commit()

        seen_connections = []

        def fake_run_scan(active_scan, region_connection, external_id, update):
            seen_connections.append(region_connection)
            update(50, "Scanning S3")
            return []

        with (
            patch("app.routes.api.verify_connection", return_value=object()),
            patch("app.routes.api.discover_regions", return_value=["us-east-1"]),
            patch("app.routes.api.run_scan", side_effect=fake_run_scan),
        ):
            execute_scan(app, scan.id, connection.id, connection.organization_id)

        db.session.expire_all()
        completed_scan = db.session.get(Scan, "scan-1")
        coverage = db.session.scalars(
            db.select(ScanCoverage).where(ScanCoverage.scan_id == "scan-1")
        ).all()
        assert completed_scan.status == "COMPLETED"
        assert len(coverage) > 0
        assert {item.region for item in coverage} == {"us-east-1"}
        assert {item.status for item in coverage} == {"COMPLETED"}
        assert seen_connections[0].session is not None
