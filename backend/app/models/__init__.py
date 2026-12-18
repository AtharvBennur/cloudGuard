from datetime import datetime, timezone
import uuid
from ..extensions import db


def utcnow():
    return datetime.now(timezone.utc)


class Organization(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = db.Column(db.String(160), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    users = db.relationship("User", backref="organization", lazy=True)


class User(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = db.Column(db.String(36), db.ForeignKey("organization.id"), nullable=False, index=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    display_name = db.Column(db.String(160), nullable=True)
    role = db.Column(db.String(32), nullable=False, default="MEMBER")
    is_admin = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)


class AWSConnection(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = db.Column(db.String(36), db.ForeignKey("organization.id"), nullable=False, index=True)
    created_by = db.Column(db.String(36), db.ForeignKey("user.id"), nullable=False)
    name = db.Column(db.String(120), nullable=False, default="AWS account")
    account_id = db.Column(db.String(12), nullable=False)
    role_arn = db.Column(db.String(512), nullable=False)
    region = db.Column(db.String(32), nullable=False)
    external_id = db.Column(db.String(128), nullable=False)
    selected_regions = db.Column(db.JSON, nullable=False, default=list)
    selected_services = db.Column(db.JSON, nullable=False, default=list)
    status = db.Column(db.String(32), nullable=False, default="AWAITING_DEPLOYMENT")
    last_error = db.Column(db.Text)
    last_verified_at = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    scans = db.relationship("Scan", backref="connection", lazy=True)


class Scan(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = db.Column(db.String(36), db.ForeignKey("organization.id"), nullable=False, index=True)
    connection_id = db.Column(db.String(36), db.ForeignKey("aws_connection.id"), nullable=False, index=True)
    status = db.Column(db.String(24), nullable=False, default="QUEUED")
    progress = db.Column(db.Integer, nullable=False, default=0)
    stage = db.Column(db.String(80), nullable=False, default="Queued")
    score = db.Column(db.Integer)
    error = db.Column(db.Text)
    started_at = db.Column(db.DateTime(timezone=True))
    completed_at = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    findings = db.relationship("Finding", backref="scan", lazy=True, cascade="all, delete-orphan")
    coverage = db.relationship("ScanCoverage", backref="scan", lazy=True, cascade="all, delete-orphan")


class ScanCoverage(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id = db.Column(db.String(36), db.ForeignKey("scan.id"), nullable=False, index=True)
    account_id = db.Column(db.String(12), nullable=False, index=True)
    region = db.Column(db.String(32), nullable=False)
    service = db.Column(db.String(48), nullable=False, index=True)
    status = db.Column(db.String(32), nullable=False)
    resources_discovered = db.Column(db.Integer, nullable=False, default=0)
    resources_scanned = db.Column(db.Integer, nullable=False, default=0)
    findings_created = db.Column(db.Integer, nullable=False, default=0)
    error_code = db.Column(db.String(80))
    error_message = db.Column(db.Text)
    started_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = db.Column(db.DateTime(timezone=True))


class Finding(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = db.Column(db.String(36), db.ForeignKey("organization.id"), nullable=False, index=True)
    scan_id = db.Column(db.String(36), db.ForeignKey("scan.id"), nullable=False, index=True)
    rule_id = db.Column(db.String(40), nullable=False, index=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(16), nullable=False, index=True)
    service = db.Column(db.String(48), nullable=False, index=True)
    source = db.Column(db.String(32), nullable=False, default="CLOUDGUARD_NATIVE", index=True)
    resource_type = db.Column(db.String(80), nullable=False)
    resource_id = db.Column(db.String(512), nullable=False)
    resource_arn = db.Column(db.String(1024))
    account_id = db.Column(db.String(12), nullable=False)
    region = db.Column(db.String(32), nullable=False)
    remediation = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(24), nullable=False, default="OPEN", index=True)
    detected_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(db.Model):
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = db.Column(db.String(36), db.ForeignKey("organization.id"), nullable=False, index=True)
    actor_id = db.Column(db.String(36), db.ForeignKey("user.id"))
    action = db.Column(db.String(80), nullable=False)
    resource_type = db.Column(db.String(80))
    resource_id = db.Column(db.String(512))
    metadata_json = db.Column(db.JSON, default=dict)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)
