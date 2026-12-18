from datetime import datetime, timedelta, timezone
import re
import secrets
import threading
import os
import boto3
from types import SimpleNamespace
from botocore.exceptions import ClientError, NoCredentialsError
from flask import Blueprint, current_app, jsonify, request, Response, send_file
from io import BytesIO
from flask_jwt_extended import create_access_token, get_jwt_identity, jwt_required
from werkzeug.security import check_password_hash, generate_password_hash
from ..extensions import db
from ..models import AuditLog, AWSConnection, Finding, Organization, Scan, ScanCoverage, User
from ..services.scanner import classify_aws_error, run_scan, score, verify_connection
from ..services.aws.permissions import get_all_required_actions, get_required_permissions
from ..services.aws.service_discovery import discover_regions
from ..services.aws.registry import SUPPORTED_SERVICES

api = Blueprint("api", __name__, url_prefix="/api")

def ok(data, status=200):
    return jsonify({"success": True, "data": data, "error": None}), status

def fail(code, message, status=400):
    return jsonify({"success": False, "data": None, "error": {"code": code, "message": message}}), status

def current_user():
    return db.session.get(User, get_jwt_identity())


def permission_status_for_session(session, region: str, service_name: str, actions: list[str]):
    if not actions:
        return {"status": "OK"}
    action = actions[0]
    probes = {
        "STS": lambda: session.client("sts").get_caller_identity(),
        "S3": lambda: session.client("s3", region_name="us-east-1").list_buckets(),
        "EC2": lambda: session.client("ec2", region_name=region or "us-east-1").describe_regions(),
        "VPC": lambda: session.client("ec2", region_name=region or "us-east-1").describe_vpcs(),
        "IAM": lambda: session.client("iam").list_users(),
        "RDS": lambda: session.client("rds", region_name=region or "us-east-1").describe_db_instances(),
        "Lambda": lambda: session.client("lambda", region_name=region or "us-east-1").list_functions(),
        "DynamoDB": lambda: session.client("dynamodb", region_name=region or "us-east-1").list_tables(),
        "EBS": lambda: session.client("ec2", region_name=region or "us-east-1").describe_volumes(),
        "KMS": lambda: session.client("kms", region_name=region or "us-east-1").list_keys(),
        "CloudTrail": lambda: session.client("cloudtrail", region_name=region or "us-east-1").describe_trails(includeShadowTrails=False),
        "CloudWatch": lambda: session.client("logs", region_name=region or "us-east-1").describe_log_groups(),
        "SNS": lambda: session.client("sns", region_name=region or "us-east-1").list_topics(),
        "SQS": lambda: session.client("sqs", region_name=region or "us-east-1").list_queues(),
        "API Gateway": lambda: session.client("apigateway", region_name=region or "us-east-1").get_rest_apis(),
        "CloudFront": lambda: session.client("cloudfront").list_distributions(),
        "Route 53": lambda: session.client("route53").list_hosted_zones(),
        "ACM": lambda: session.client("acm", region_name=region or "us-east-1").list_certificates(),
        "ECR": lambda: session.client("ecr", region_name=region or "us-east-1").describe_repositories(),
        "ECS": lambda: session.client("ecs", region_name=region or "us-east-1").list_clusters(),
        "EKS": lambda: session.client("eks", region_name=region or "us-east-1").list_clusters(),
        "ELB": lambda: session.client("elbv2", region_name=region or "us-east-1").describe_load_balancers(),
        "WAF": lambda: session.client("wafv2", region_name=region or "us-east-1").list_web_acls(Scope="REGIONAL"),
        "ElastiCache": lambda: session.client("elasticache", region_name=region or "us-east-1").describe_cache_clusters(),
        "OpenSearch": lambda: session.client("es", region_name=region or "us-east-1").list_domain_names(),
        "Redshift": lambda: session.client("redshift", region_name=region or "us-east-1").describe_clusters(),
        "Backup": lambda: session.client("backup", region_name=region or "us-east-1").list_backup_plans(),
        "EventBridge": lambda: session.client("events", region_name=region or "us-east-1").list_event_buses(),
        "Step Functions": lambda: session.client("states", region_name=region or "us-east-1").list_state_machines(),
        "Auto Scaling": lambda: session.client("autoscaling", region_name=region or "us-east-1").describe_auto_scaling_groups(),
        "Glue": lambda: session.client("glue", region_name=region or "us-east-1").get_databases(),
        "Kinesis": lambda: session.client("kinesis", region_name=region or "us-east-1").list_streams(),
    }
    probe = probes.get(service_name)
    if not probe:
        return {"status": "OK"}
    try:
        probe()
        return {"status": "OK"}
    except ClientError as exc:
        aws_error = exc.response.get("Error", {})
        code = aws_error.get("Code")
        if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedException", "Forbidden"}:
            return {"status": "MISSING_PERMISSION", "permission": action}
        return {"status": "ERROR", "error_code": code, "message": aws_error.get("Message")}


def validate_aws_connection(role_arn, account_id, external_id, region, expected_role_name="CloudGuardSecurityRole"):
    try:
        session = verify_connection(role_arn, account_id, external_id, region, expected_role_name)
        identity = session.client("sts").get_caller_identity()
        regions = discover_regions(session, region)
        services = {}
        for service_name, actions in get_required_permissions().items():
            services[service_name] = permission_status_for_session(session, region, service_name, actions)
        return {
            "connected": True,
            "account_id": identity.get("Account"),
            "arn": identity.get("Arn"),
            "user_id": identity.get("Account"),
            "regions_available": len(regions),
            "services": services,
        }
    except Exception as exc:
        error_code = type(exc).__name__
        message = str(exc)
        if isinstance(exc, ClientError):
            error = exc.response.get("Error", {})
            error_code = error.get("Code", error_code)
            message = error.get("Message", message)
        return {
            "connected": False,
            "stage": "STS_ASSUME_ROLE",
            "error_code": error_code,
            "aws_message": message,
            "required_permission": "sts:AssumeRole",
        }


def log(user, action, resource_type=None, resource_id=None, metadata=None):
    db.session.add(AuditLog(organization_id=user.organization_id, actor_id=user.id, action=action, resource_type=resource_type, resource_id=resource_id, metadata_json=metadata or {}))

def serialize_scan(scan):
    error_detail = scan.error.split(": ", 1)[1] if scan.error and scan.error.startswith("AWS_SCAN_FAILED: ") else None
    return {"id": scan.id, "status": scan.status, "progress": scan.progress, "stage": scan.stage, "score": scan.score, "error": "AWS_SCAN_FAILED" if scan.error else None, "error_detail": error_detail, "connection_id": scan.connection_id, "created_at": scan.created_at.isoformat(), "completed_at": scan.completed_at.isoformat() if scan.completed_at else None}

def serialize_coverage(item):
    return {"id": item.id, "scan_id": item.scan_id, "account_id": item.account_id, "region": item.region, "service": item.service, "status": item.status, "resources_discovered": item.resources_discovered, "resources_scanned": item.resources_scanned, "findings_created": item.findings_created, "error_code": item.error_code, "error_message": item.error_message, "started_at": item.started_at.isoformat(), "completed_at": item.completed_at.isoformat() if item.completed_at else None}

def serialize_finding(item):
    detected_at = item.detected_at or datetime.now(timezone.utc)
    return {"id": item.id, "scan_id": item.scan_id, "rule_id": item.rule_id, "title": item.title, "description": item.description, "severity": item.severity, "service": item.service, "source": item.source, "resource_type": item.resource_type, "resource_id": item.resource_id, "resource_arn": item.resource_arn, "account_id": item.account_id, "region": item.region, "remediation": item.remediation, "status": item.status, "detected_at": detected_at.isoformat()}

def finding_identity(item):
    return item.account_id, item.region, item.service, item.rule_id, item.resource_id

def upsert_findings(scan, items):
    for item in items:
        if getattr(item, "detected_at", None) is None:
            item.detected_at = datetime.now(timezone.utc)
        matches = db.session.scalars(db.select(Finding).where(
            Finding.organization_id == item.organization_id,
            Finding.account_id == item.account_id,
            Finding.region == item.region,
            Finding.service == item.service,
            Finding.rule_id == item.rule_id,
            Finding.resource_id == item.resource_id,
        ).order_by(Finding.detected_at.desc())).all()
        if not matches:
            db.session.add(item)
            continue
        existing = matches[0]
        existing.scan_id = scan.id
        existing.title = item.title
        existing.description = item.description
        existing.severity = item.severity
        existing.service = item.service
        existing.source = item.source or "CLOUDGUARD_NATIVE"
        existing.resource_type = item.resource_type
        existing.resource_arn = item.resource_arn
        existing.account_id = item.account_id
        existing.region = item.region
        existing.remediation = item.remediation
        existing.status = "OPEN"
        existing.detected_at = item.detected_at or datetime.now(timezone.utc)
        for duplicate in matches[1:]:
            db.session.delete(duplicate)

def unique_findings(items):
    unique = {}
    for item in items:
        key = finding_identity(item)
        item_detected_at = getattr(item, "detected_at", None)
        existing_detected_at = getattr(unique[key], "detected_at", None) if key in unique else None
        if (
            key not in unique
            or (item_detected_at is not None and existing_detected_at is not None and item_detected_at > existing_detected_at)
            or (item_detected_at is not None and existing_detected_at is None)
        ):
            unique[key] = item
    return list(unique.values())

@api.post("/auth/register")
def register():
    payload = request.get_json(silent=True) or {}
    email, password = payload.get("email", "").strip().lower(), payload.get("password", "")
    if len(email) < 5 or len(password) < 12:
        return fail("VALIDATION_ERROR", "Use a valid email and a password of at least 12 characters.")
    if db.session.scalar(db.select(User).where(User.email == email)):
        return fail("EMAIL_EXISTS", "An account with this email already exists.", 409)
    organization = Organization(name=payload.get("organization_name", "My organization").strip() or "My organization")
    display_name = str(payload.get("display_name", "")).strip() or email.split("@")[0]
    admin_emails = {value.strip().lower() for value in current_app.config.get("CLOUDGUARD_ADMIN_EMAILS", "").split(",") if value.strip()}
    first_user = db.session.scalar(db.select(db.func.count(User.id))) == 0
    is_admin = first_user or email in admin_emails
    user = User(organization=organization, email=email, display_name=display_name, password_hash=generate_password_hash(password), role="ADMIN" if is_admin else "MEMBER", is_admin=is_admin)
    db.session.add(user); db.session.flush(); log(user, "REGISTERED"); db.session.commit()
    return ok({"token": create_access_token(identity=user.id), "user": {"id": user.id, "email": user.email}}, 201)

@api.post("/auth/login")
def login():
    payload = request.get_json(silent=True) or {}
    email = payload.get("email", "").strip().lower()
    password = payload.get("password", "")
    
    if not email or not password:
        return fail("VALIDATION_ERROR", "Email and password are required.", 400)
    
    user = db.session.scalar(db.select(User).where(User.email == email))
    if not user:
        return fail("INVALID_CREDENTIALS", "Email or password is incorrect.", 401)
    
    if not check_password_hash(user.password_hash, password):
        return fail("INVALID_CREDENTIALS", "Email or password is incorrect.", 401)
    
    log(user, "LOGIN"); db.session.commit()
    return ok({"token": create_access_token(identity=user.id), "user": {"id": user.id, "email": user.email}})

@api.post("/auth/logout")
@jwt_required()
def logout():
    user = current_user(); log(user, "LOGOUT"); db.session.commit(); return ok({})

@api.get("/auth/me")
@jwt_required()
def me():
    user = current_user()
    organization = db.session.get(Organization, user.organization_id)
    return ok({"id": user.id, "email": user.email, "display_name": user.display_name or user.email.split("@")[0], "organization_id": user.organization_id, "organization_name": organization.name if organization else "My organization", "role": user.role, "is_admin": user.is_admin})

@api.patch("/auth/me")
@jwt_required()
def update_me():
    user = current_user(); payload = request.get_json(silent=True) or {}
    display_name = str(payload.get("display_name", "")).strip()
    organization_name = str(payload.get("organization_name", "")).strip()
    if display_name:
        user.display_name = display_name[:160]
    if organization_name:
        organization = db.session.get(Organization, user.organization_id)
        if organization:
            organization.name = organization_name[:160]
    db.session.commit()
    return me()

@api.get("/aws-connections")
@jwt_required()
def connections():
    user = current_user(); items = db.session.scalars(db.select(AWSConnection).where(AWSConnection.organization_id == user.organization_id, AWSConnection.status != "DISCONNECTED").order_by(AWSConnection.created_at.desc())).all()
    return ok([{"id": x.id, "name": x.name, "account_id": x.account_id, "role_arn": x.role_arn, "region": x.region, "selected_regions": x.selected_regions or [x.region], "selected_services": x.selected_services or sorted(SUPPORTED_SERVICES), "status": x.status, "last_error": x.last_error, "last_verified_at": x.last_verified_at.isoformat() if x.last_verified_at else None} for x in items])

@api.get("/aws-connections/<connection_id>")
@jwt_required()
def connection_detail(connection_id):
    user = current_user(); item = db.session.scalar(db.select(AWSConnection).where(AWSConnection.id == connection_id, AWSConnection.organization_id == user.organization_id))
    if not item: return fail("NOT_FOUND", "AWS connection not found.", 404)
    return ok({"id": item.id, "name": item.name, "account_id": item.account_id, "role_arn": item.role_arn, "region": item.region, "status": item.status, "last_error": item.last_error, "last_verified_at": item.last_verified_at.isoformat() if item.last_verified_at else None})

@api.post("/aws-connections/prepare")
@jwt_required()
def prepare_aws_connection():
    user = current_user(); payload = request.get_json(silent=True) or {}
    account_id = str(payload.get("account_id", "")).strip()
    if not re.fullmatch(r"[0-9]{12}", account_id): return fail("INVALID_ACCOUNT_ID", "AWS Account ID must contain exactly 12 digits.")
    selected_regions = payload.get("selected_regions") or [payload.get("region", current_app.config["AWS_DEFAULT_REGION"])]
    selected_services = payload.get("selected_services") or sorted(SUPPORTED_SERVICES)
    if not isinstance(selected_regions, list) or not selected_regions: return fail("VALIDATION_ERROR", "Select at least one AWS region.")
    if not isinstance(selected_services, list) or not selected_services: return fail("VALIDATION_ERROR", "Select at least one AWS service.")
    selected_services = sorted(set(selected_services).intersection(SUPPORTED_SERVICES))
    if not selected_services: return fail("INVALID_SERVICES", "No supported AWS services were selected.")
    duplicate = db.session.scalar(db.select(AWSConnection).where(AWSConnection.organization_id == user.organization_id, AWSConnection.account_id == account_id, AWSConnection.status != "DISCONNECTED"))
    if duplicate:
        if duplicate.status in {"AWAITING_DEPLOYMENT", "ROLE_SUBMITTED", "VERIFYING", "VERIFICATION_FAILED"}:
            return ok(connection_package(duplicate), 200)
        return fail("CONNECTION_EXISTS", "This AWS account is already connected.", 409)
    external_id = f"cloudguard-{secrets.token_urlsafe(24)}"
    item = AWSConnection(organization_id=user.organization_id, created_by=user.id, account_id=account_id, role_arn="", region=selected_regions[0], external_id=external_id, selected_regions=selected_regions, selected_services=selected_services)
    db.session.add(item); log(user, "AWS_CONNECTION_CREATED", "AWSConnection", item.id, {"account_id": account_id}); db.session.commit()
    template = cloudformation_template(current_app.config["CLOUDGUARD_AWS_ACCOUNT_ID"], external_id, current_app.config["CLOUDGUARD_ROLE_NAME"])
    return ok({"connection_id": item.id, "account_id": account_id, "external_id": external_id, "role_name": current_app.config["CLOUDGUARD_ROLE_NAME"], "selected_regions": selected_regions, "selected_services": selected_services, "template": template}, 201)

def connection_package(item):
    return {"connection_id": item.id, "account_id": item.account_id, "external_id": item.external_id, "role_name": current_app.config["CLOUDGUARD_ROLE_NAME"], "selected_regions": item.selected_regions or [item.region], "selected_services": item.selected_services or sorted(SUPPORTED_SERVICES), "template": cloudformation_template(current_app.config["CLOUDGUARD_AWS_ACCOUNT_ID"], item.external_id, current_app.config["CLOUDGUARD_ROLE_NAME"])}

def _cloudformation_template(cloudguard_account_id, external_id, role_name):
    """Generate the CloudFormation template delivered to customers.

    Per product requirements the generated template MUST:
      - have exactly one parameter: ExternalId (required, NoEcho, MinLength=16)
      - NOT include a CloudGuardAccountId parameter
      - hardcode the CloudGuard account ID principal to arn:aws:iam::595529182661:root
      - require sts:ExternalId condition using !Ref ExternalId
      - create CloudGuardSecurityRole and output RoleArn
    """
    hosting_account_id = cloudguard_account_id or "595529182661"
    actions = get_all_required_actions()
    actions_yaml = "\n".join(f"                  - {action}" for action in actions)
    return f"""AWSTemplateFormatVersion: '2010-09-09'\nDescription: CloudGuard read-only security posture role\nParameters:\n  ExternalId:\n    Type: String\n    NoEcho: true\n    MinLength: 16\n    Description: Unique External ID generated by CloudGuard for this connection.\nResources:\n  CloudGuardSecurityRole:\n    Type: AWS::IAM::Role\n    Properties:\n      RoleName: {role_name}\n      Description: Read-only access for CloudGuard posture scans.\n      Tags:\n        - Key: CloudGuardManaged\n          Value: 'true'\n        - Key: CloudGuardVersion\n          Value: '2.0.0'\n      AssumeRolePolicyDocument:\n        Version: '2012-10-17'\n        Statement:\n          - Effect: Allow\n            Principal:\n                  AWS: arn:aws:iam::{hosting_account_id}:root\n            Action: sts:AssumeRole\n            Condition:\n              StringEquals:\n                sts:ExternalId: !Ref ExternalId\n      Policies:\n        - PolicyName: CloudGuardScannerReadOnly\n          PolicyDocument:\n            Version: '2012-10-17'\n            Statement:\n              - Effect: Allow\n                Action:\n{actions_yaml}\n                Resource: '*'\nOutputs:\n  RoleArn:\n    Value: !GetAtt CloudGuardSecurityRole.Arn\n"""

def cloudformation_template(cloudguard_account_id, external_id, role_name):
    return _cloudformation_template(cloudguard_account_id, external_id, role_name)

@api.get("/aws-connections/<connection_id>/template")
@jwt_required()
def download_template(connection_id):
    user = current_user(); item = db.session.scalar(db.select(AWSConnection).where(AWSConnection.id == connection_id, AWSConnection.organization_id == user.organization_id))
    if not item: return fail("NOT_FOUND", "Connection package not found.", 404)
    return Response(cloudformation_template(current_app.config["CLOUDGUARD_AWS_ACCOUNT_ID"], item.external_id, current_app.config["CLOUDGUARD_ROLE_NAME"]), mimetype="text/yaml", headers={"Content-Disposition": "attachment; filename=cloudguard-role.yaml"})

@api.get("/aws/permissions")
@jwt_required()
def aws_permissions():
    return ok(get_required_permissions())

@api.post("/aws/validate-permissions")
@jwt_required()
def validate_permissions():
    user = current_user(); payload = request.get_json(silent=True) or {}
    connection_id = payload.get("connection_id")
    if connection_id:
        connection = db.session.scalar(db.select(AWSConnection).where(AWSConnection.id == connection_id, AWSConnection.organization_id == user.organization_id))
        if not connection: return fail("NOT_FOUND", "AWS connection not found.", 404)
        role_arn, account_id, external_id, region = connection.role_arn, connection.account_id, connection.external_id, connection.region
    else:
        role_arn = str(payload.get("role_arn", "")).strip(); account_id = str(payload.get("account_id", "")).strip(); external_id = str(payload.get("external_id", "")).strip(); region = payload.get("region") or current_app.config["AWS_DEFAULT_REGION"]
        if not role_arn or not account_id or not external_id:
            return fail("VALIDATION_ERROR", "role_arn, account_id, and external_id are required.", 400)
    result = validate_aws_connection(role_arn, account_id, external_id, region, current_app.config["CLOUDGUARD_ROLE_NAME"])
    if not result.get("connected"):
        return fail("AWS_CONNECTION_DIAGNOSTIC_FAILED", result.get("aws_message") or "CloudGuard could not validate the AWS connection.", 422)
    return ok(result)

@api.post("/aws/test-connection")
@jwt_required()
def test_connection():
    user = current_user(); payload = request.get_json(silent=True) or {}
    role_arn = str(payload.get("role_arn", "")).strip(); account_id = str(payload.get("account_id", "")).strip(); external_id = str(payload.get("external_id", "")).strip(); region = payload.get("region") or current_app.config["AWS_DEFAULT_REGION"]
    if not role_arn or not account_id or not external_id:
        return fail("VALIDATION_ERROR", "role_arn, account_id, and external_id are required.", 400)
    result = validate_aws_connection(role_arn, account_id, external_id, region, current_app.config["CLOUDGUARD_ROLE_NAME"])
    if not result.get("connected"):
        return fail("AWS_TEST_CONNECTION_FAILED", result.get("aws_message") or "CloudGuard could not validate the AWS connection.", 422)
    return ok({
        "success": True,
        "account_id": result["account_id"],
        "role_arn": role_arn,
        "sts_verified": True,
        "regions_discovered": result["regions_available"],
        "services": result["services"],
    })

@api.post("/aws-connections/verify")
@jwt_required()
def verify_aws_connection():
    user = current_user(); payload = request.get_json(silent=True) or {}
    item = db.session.scalar(db.select(AWSConnection).where(AWSConnection.id == payload.get("connection_id"), AWSConnection.organization_id == user.organization_id))
    if not item: return fail("NOT_FOUND", "Connection package not found.", 404)
    role_arn, region = str(payload.get("role_arn", "")).strip(), payload.get("region", item.region)
    try:
        verify_connection(role_arn, item.account_id, item.external_id, region, current_app.config["CLOUDGUARD_ROLE_NAME"])
    except Exception as error:
        item.role_arn, item.region = role_arn, region
        item.status, item.last_error = "VERIFICATION_FAILED", "AWS role verification failed"; db.session.commit()
        current_app.logger.warning("AWS role verification failed: %s", error)
        if isinstance(error, NoCredentialsError):
            return fail("CLOUDGUARD_AWS_IDENTITY_MISSING", "The CloudGuard backend has no AWS identity to call STS. Configure its AWS role or deployment credentials.", 422)
        if isinstance(error, ClientError):
            err = error.response.get("Error", {})
            code = err.get("Code")
            aws_message = err.get("Message", str(error))
            # Preserve the real AWS error code/message rather than substituting a generic credentials message.
            if code == "AccessDenied":
                message = f"STS denied AssumeRole: {aws_message}"
            elif code in {"NoSuchEntity", "ResourceNotFoundException"}:
                message = f"CloudGuardSecurityRole not found: {aws_message}"
            else:
                # For InvalidClientTokenId, ExpiredToken, etc. return the AWS message so the caller can see the precise failure category.
                message = aws_message
            return fail(f"AWS_{code.upper() if code else 'ROLE_VERIFICATION_FAILED'}", message, 422)
        return fail("AWS_ROLE_VERIFICATION_FAILED", "CloudGuard could not verify this role. Check the trust policy, external ID, and permissions.", 422)
    item.role_arn, item.region, item.status, item.last_error, item.last_verified_at = role_arn, region, "CONNECTED", None, datetime.now(timezone.utc)
    log(user, "AWS_CONNECTION_VERIFIED", "AWSConnection", item.id, {"account_id": item.account_id}); db.session.commit()
    return ok({"id": item.id, "status": item.status, "account_id": item.account_id, "role_arn": item.role_arn, "region": item.region})

@api.post("/aws-connections/<connection_id>/reverify")
@jwt_required()
def reverify_aws_connection(connection_id):
    user = current_user(); item = db.session.scalar(db.select(AWSConnection).where(AWSConnection.id == connection_id, AWSConnection.organization_id == user.organization_id))
    if not item or not item.role_arn: return fail("NOT_FOUND", "A submitted role is required before re-verification.", 404)
    try:
        verify_connection(item.role_arn, item.account_id, item.external_id, item.region, current_app.config["CLOUDGUARD_ROLE_NAME"])
    except Exception:
        item.status, item.last_error = "VERIFICATION_FAILED", "AWS role verification failed"; db.session.commit()
        return fail("AWS_VERIFICATION_FAILED", "CloudGuard could not re-verify this role.", 422)
    item.status, item.last_error, item.last_verified_at = "CONNECTED", None, datetime.now(timezone.utc); log(user, "AWS_CONNECTION_VERIFIED", "AWSConnection", item.id); db.session.commit()
    return ok({"id": item.id, "status": item.status, "last_verified_at": item.last_verified_at.isoformat()})

@api.delete("/aws-connections/<connection_id>")
@jwt_required()
def disconnect_aws_connection(connection_id):
    user = current_user(); item = db.session.scalar(db.select(AWSConnection).where(AWSConnection.id == connection_id, AWSConnection.organization_id == user.organization_id))
    if not item: return fail("NOT_FOUND", "AWS connection not found.", 404)
    item.status = "DISCONNECTED"; log(user, "AWS_CONNECTION_DISCONNECTED", "AWSConnection", item.id); db.session.commit(); return ok({"id": item.id, "status": item.status})

@api.post("/scans")
@jwt_required()
def create_scan():
    user = current_user(); payload = request.get_json(silent=True) or {}; connection = db.session.scalar(db.select(AWSConnection).where(AWSConnection.id == payload.get("connection_id"), AWSConnection.organization_id == user.organization_id, AWSConnection.status == "CONNECTED"))
    if not connection: return fail("CONNECTION_NOT_FOUND", "Choose a verified AWS connection.", 404)
    selected_regions = payload.get("selected_regions")
    selected_services = payload.get("selected_services")
    if isinstance(selected_regions, list) and selected_regions:
        connection.selected_regions = selected_regions
    if isinstance(selected_services, list) and selected_services:
        connection.selected_services = sorted(set(selected_services).intersection(SUPPORTED_SERVICES))
    if not connection.selected_services:
        connection.selected_services = sorted(SUPPORTED_SERVICES)
    running = db.session.scalar(db.select(Scan).where(Scan.connection_id == connection.id, Scan.status.in_(["QUEUED", "RUNNING"])))
    if running: return fail("SCAN_ALREADY_RUNNING", "A scan is already running for this AWS connection.", 409)
    scan = Scan(organization_id=user.organization_id, connection_id=connection.id); db.session.add(scan); log(user, "SCAN_STARTED", "Scan", scan.id); db.session.commit()
    current_app.logger.info("SCAN_CREATE scan_id=%s connection_id=%s account_id=%s region=%s", scan.id, connection.id, connection.account_id, connection.region)
    app = current_app._get_current_object()
    if os.getenv("VERCEL"):
        scan.status = "RUNNING"
        scan.stage = "Preparing scan"
        db.session.commit()
    else:
        threading.Thread(target=execute_scan, args=(app, scan.id, connection.id, user.organization_id), daemon=True).start()
    return ok(serialize_scan(scan), 202)

@api.post("/scans/<scan_id>/continue")
@jwt_required()
def continue_scan(scan_id):
    user = current_user()
    scan = db.session.scalar(db.select(Scan).where(Scan.id == scan_id, Scan.organization_id == user.organization_id))
    if not scan:
        return fail("NOT_FOUND", "Scan not found.", 404)
    if scan.status not in {"QUEUED", "RUNNING"}:
        return ok(serialize_scan(scan))

    connection = db.session.get(AWSConnection, scan.connection_id)
    if not connection or connection.status != "CONNECTED":
        scan.status = "FAILED"
        scan.error = "AWS_SCAN_FAILED: AWS connection is not connected"
        scan.stage = "Scan failed"
        db.session.commit()
        return ok(serialize_scan(scan))

    try:
        scan.status = "RUNNING"
        db.session.commit()
        discovery_session = verify_connection(
            connection.role_arn,
            connection.account_id,
            connection.external_id,
            connection.region,
            current_app.config["CLOUDGUARD_ROLE_NAME"],
        )
        selected_regions = connection.selected_regions or [connection.region]
        discovered = discover_regions(discovery_session, connection.region)
        regions = [region for region in discovered if region in selected_regions] or list(selected_regions)
        selected_services = set(connection.selected_services or sorted(SUPPORTED_SERVICES))

        existing = db.session.scalars(db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id)).all()
        if not existing:
            coverage = [
                ScanCoverage(
                    scan_id=scan.id,
                    account_id=connection.account_id,
                    region=region,
                    service=service,
                    status="SCANNING",
                )
                for region in regions
                for service in sorted(selected_services)
            ]
            db.session.add_all(coverage)
            db.session.commit()

        coverage_item = db.session.scalar(
            db.select(ScanCoverage)
            .where(ScanCoverage.scan_id == scan.id, ScanCoverage.status == "SCANNING")
            .order_by(ScanCoverage.region, ScanCoverage.service)
        )
        if coverage_item:
            region_connection = SimpleNamespace(
                role_arn=connection.role_arn,
                account_id=connection.account_id,
                region=coverage_item.region,
                external_id=connection.external_id,
                session=discovery_session,
                selected_services={coverage_item.service},
            )
            scan.progress = 5
            scan.stage = f"Scanning {coverage_item.service} in {coverage_item.region}"
            db.session.commit()

            items = run_scan(scan, region_connection, connection.external_id, lambda progress, stage: None)
            upsert_findings(scan, items)

            coverage_item.status = "COMPLETED"
            coverage_item.resources_scanned = len(items)
            coverage_item.findings_created = len(items)
            coverage_item.completed_at = datetime.now(timezone.utc)

            all_coverage = db.session.scalars(db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id)).all()
            completed_count = sum(item.status == "COMPLETED" for item in all_coverage)
            scan.progress = min(95, int(completed_count * 100 / max(len(all_coverage), 1)))
            scan.stage = f"Scanning {completed_count} of {len(all_coverage)} service regions"
            db.session.commit()

        remaining = db.session.scalar(
            db.select(db.func.count(ScanCoverage.id))
            .where(ScanCoverage.scan_id == scan.id, ScanCoverage.status == "SCANNING")
        ) or 0
        if remaining == 0:
            open_findings = unique_findings(
                db.session.scalars(
                    db.select(Finding).where(
                        Finding.organization_id == user.organization_id,
                        Finding.status == "OPEN",
                    )
                ).all()
            )
            scan.score = score(open_findings)
            scan.status = "COMPLETED"
            scan.progress = 100
            scan.stage = f"Scan completed across {len(set(item.region for item in db.session.scalars(db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id)).all()))} regions"
            scan.completed_at = datetime.now(timezone.utc)
            db.session.commit()

        return ok(serialize_scan(scan))
    except Exception as error:
        diagnostic = classify_aws_error(error)
        detail = f"{diagnostic['aws_code']}: {diagnostic['message']}"
        scan.status = "FAILED"
        scan.error = f"AWS_SCAN_FAILED: {detail}"
        scan.stage = "Scan failed"
        scan.completed_at = datetime.now(timezone.utc)
        failed = db.session.scalars(
            db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id, ScanCoverage.status == "SCANNING")
        ).all()
        for item in failed:
            item.status = "FAILED"
            item.error_code = diagnostic["aws_code"]
            item.error_message = detail
            item.completed_at = datetime.now(timezone.utc)
        db.session.commit()
        return ok(serialize_scan(scan))


def execute_scan(app, scan_id, connection_id, organization_id):
    with app.app_context():
        import sys
        print(f"DEBUG: execute_scan started scan_id={scan_id}", file=sys.stderr)
        scan = db.session.get(Scan, scan_id); connection = db.session.get(AWSConnection, connection_id)
        try:
            print(f"DEBUG: connection.region = {connection.region}", file=sys.stderr)
            app.logger.info("SCAN_START scan_id=%s account_id=%s region=%s", scan.id, connection.account_id, connection.region)
            scan.status, scan.started_at = "RUNNING", datetime.now(timezone.utc); db.session.commit()
            discovery_session = verify_connection(connection.role_arn, connection.account_id, connection.external_id, connection.region, current_app.config["CLOUDGUARD_ROLE_NAME"])
            discovered_regions = discover_regions(discovery_session, connection.region)
            selected_regions = connection.selected_regions or [connection.region]
            regions = [region for region in discovered_regions if region in selected_regions] or list(selected_regions)
            selected_services = set(connection.selected_services or sorted(SUPPORTED_SERVICES))
            services = sorted(selected_services)
            app.logger.info("REGION_DISCOVERY scan_id=%s regions=%s", scan.id, regions)
            coverage = [ScanCoverage(scan_id=scan.id, account_id=connection.account_id, region=region, service=service, status="SCANNING") for region in regions for service in services]
            db.session.add_all(coverage); db.session.commit()

            # A commit expires the new coverage models.  Keeping those expired
            # instances in this long-lived worker session makes SQLAlchemy try to
            # flush their missing attribute state with every progress commit,
            # resulting in KeyError("region").  Detach them and re-load only the
            # scan/connection models the worker needs for the scan itself.
            db.session.expunge_all()
            scan = db.session.get(Scan, scan_id)
            connection = db.session.get(AWSConnection, connection_id)
            def update(progress, stage):
                scan.progress, scan.stage = progress, stage; db.session.commit()
            connection_role_arn = connection.role_arn
            connection_account_id = connection.account_id
            connection_external_id = connection.external_id
            items = []
            for region in regions:
                region_connection = SimpleNamespace(
                    role_arn=connection_role_arn,
                    account_id=connection_account_id,
                    region=region,
                    external_id=connection_external_id,
                    session=discovery_session,
                    selected_services=selected_services,
                )
                app.logger.info("SERVICE_SCAN scan_id=%s region=%s", scan.id, region)
                items.extend(run_scan(scan, region_connection, connection_external_id, update))
            upsert_findings(scan, items)
            completed_coverage = db.session.scalars(
                db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id)
            ).all()
            for item in completed_coverage:
                item.status = "COMPLETED"
                item.findings_created = sum(1 for finding_item in items if finding_item.service == item.service and finding_item.region == item.region)
                item.resources_scanned = item.findings_created
                item.completed_at = datetime.now(timezone.utc)
            scan_items = unique_findings(items)
            scan.score = score(scan_items)
            scan.status, scan.progress, scan.stage, scan.completed_at = "COMPLETED", 100, f"Scan completed across {len(regions)} enabled regions", datetime.now(timezone.utc)
            app.logger.info("SCAN_COMPLETE scan_id=%s findings=%s status=COMPLETED", scan.id, len(items))
            db.session.commit()
        except Exception as error:
            import traceback
            tb = traceback.format_exc()
            # Log full traceback to help debug
            app.logger.error("SCAN_EXCEPTION scan_id=%s error_type=%s error_msg=%s traceback=%s", 
                scan.id, type(error).__name__, str(error)[:200], tb)
            app.logger.exception("Scan failed")
            db.session.rollback()
            diagnostic = classify_aws_error(error)
            detail = f"{diagnostic['aws_code']}: {diagnostic['message']}"
            if diagnostic["type"] == "APPLICATION_ERROR":
                detail = f"Application error: {diagnostic['message']}"
            failed_coverage = db.session.scalars(db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id, ScanCoverage.status == "SCANNING")).all()
            for item in failed_coverage:
                item.status = "PERMISSION_DENIED" if diagnostic["type"] == "PERMISSION_DENIED" else "FAILED"
                item.error_code = diagnostic["aws_code"]
                item.error_message = detail
                item.completed_at = datetime.now(timezone.utc)
            scan.status, scan.error, scan.stage = "FAILED", f"AWS_SCAN_FAILED: {detail}", "Scan failed"; db.session.commit()

@api.get("/scans/<scan_id>/coverage")
@jwt_required()
def scan_coverage(scan_id):
    user = current_user(); scan = db.session.scalar(db.select(Scan).where(Scan.id == scan_id, Scan.organization_id == user.organization_id))
    if not scan: return fail("NOT_FOUND", "Scan not found.", 404)
    return ok([serialize_coverage(item) for item in db.session.scalars(db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id).order_by(ScanCoverage.region, ScanCoverage.service)).all()])

@api.get("/coverage")
@jwt_required()
def latest_coverage():
    user = current_user(); scan = db.session.scalar(db.select(Scan).where(Scan.organization_id == user.organization_id).order_by(Scan.created_at.desc()))
    scan_id = request.args.get("scan_id")
    if scan_id:
        scan = db.session.scalar(db.select(Scan).where(Scan.id == scan_id, Scan.organization_id == user.organization_id))
    if not scan: return ok([])
    return ok([serialize_coverage(item) for item in db.session.scalars(db.select(ScanCoverage).where(ScanCoverage.scan_id == scan.id).order_by(ScanCoverage.region, ScanCoverage.service)).all()])

@api.get("/scans")
@jwt_required()
def scans():
    user = current_user(); items = db.session.scalars(db.select(Scan).where(Scan.organization_id == user.organization_id).order_by(Scan.created_at.desc())).all(); return ok([serialize_scan(x) for x in items])

@api.get("/scans/<scan_id>")
@jwt_required()
def scan_detail(scan_id):
    user = current_user(); item = db.session.scalar(db.select(Scan).where(Scan.id == scan_id, Scan.organization_id == user.organization_id)); return ok(serialize_scan(item)) if item else fail("NOT_FOUND", "Scan not found.", 404)

@api.get("/findings")
@jwt_required()
def findings():
    user = current_user(); query = db.select(Finding).where(Finding.organization_id == user.organization_id).order_by(Finding.detected_at.desc())
    severity = request.args.get("severity"); service = request.args.get("service"); search = request.args.get("search"); account_id = request.args.get("account_id"); scan_id = request.args.get("scan_id")
    if severity: query = query.where(Finding.severity == severity.upper())
    if service: query = query.where(Finding.service == service)
    if account_id: query = query.where(Finding.account_id == account_id)
    if scan_id: query = query.where(Finding.scan_id == scan_id)
    if search: query = query.where(db.or_(Finding.title.ilike(f"%{search}%"), Finding.service.ilike(f"%{search}%"), Finding.resource_type.ilike(f"%{search}%"), Finding.resource_id.ilike(f"%{search}%"), Finding.resource_arn.ilike(f"%{search}%"), Finding.account_id.ilike(f"%{search}%"), Finding.region.ilike(f"%{search}%")))
    return ok([serialize_finding(x) for x in db.session.scalars(query).all()])

@api.get("/assets")
@jwt_required()
def assets():
    user = current_user()
    account_id = request.args.get("account_id")
    search = request.args.get("search", "").strip().lower()
    items_query = db.select(Finding).where(Finding.organization_id == user.organization_id)
    if account_id:
        items_query = items_query.where(Finding.account_id == account_id)
    scan_id = request.args.get("scan_id")
    if scan_id:
        items_query = items_query.where(Finding.scan_id == scan_id)
    items = db.session.scalars(items_query.order_by(Finding.detected_at.desc())).all()
    unique = {}
    for item in items:
        key = (item.account_id, item.region, item.resource_type, item.resource_id)
        searchable = f"{item.service} {item.resource_type} {item.resource_id} {item.resource_arn or ''}".lower()
        if search and search not in searchable:
            continue
        if key not in unique:
            unique[key] = {"account_id": item.account_id, "region": item.region, "resource_type": item.resource_type, "resource_id": item.resource_id, "resource_arn": item.resource_arn, "findings": 0}
        unique[key]["findings"] += 1 if item.status == "OPEN" else 0
    return ok(list(unique.values()))

@api.get("/dashboard")
@jwt_required()
def dashboard():
    user = current_user()
    stale_running = db.session.scalars(
        db.select(Scan).where(
            Scan.organization_id == user.organization_id,
            Scan.status.in_(["QUEUED", "RUNNING"]),
            Scan.created_at < datetime.now(timezone.utc) - timedelta(minutes=10),
        )
    ).all()
    for stale in stale_running:
        stale.status = "FAILED"
        stale.error = "AWS_SCAN_FAILED: Scan stalled and was stopped"
        stale.stage = "Scan failed"
        stale.completed_at = datetime.now(timezone.utc)
    if stale_running:
        db.session.commit()
    account_id = request.args.get("account_id")
    scan_id = request.args.get("scan_id")
    findings_query = db.select(Finding).where(Finding.organization_id == user.organization_id, Finding.status == "OPEN")
    if account_id:
        findings_query = findings_query.where(Finding.account_id == account_id)
    if scan_id:
        findings_query = findings_query.where(Finding.scan_id == scan_id)
    findings_list = unique_findings(db.session.scalars(findings_query).all())
    latest_query = db.select(Scan).join(AWSConnection, AWSConnection.id == Scan.connection_id).where(Scan.organization_id == user.organization_id)
    if account_id:
        latest_query = latest_query.where(AWSConnection.account_id == account_id)
    if scan_id:
        latest_query = latest_query.where(Scan.id == scan_id)
    latest = db.session.scalar(latest_query.order_by(Scan.created_at.desc()))
    security_score = score(findings_list)
    if latest:
        latest.score = security_score
        db.session.commit()
    counts = {level: sum(1 for x in findings_list if x.severity == level) for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}; services = {}
    for item in findings_list: services[item.service] = services.get(item.service, 0) + 1
    return ok({"score": security_score, "counts": counts, "active_accounts": db.session.scalar(db.select(db.func.count(AWSConnection.id)).where(AWSConnection.organization_id == user.organization_id, AWSConnection.status == "CONNECTED")) or 0, "last_scan": serialize_scan(latest) if latest else None, "findings_by_service": services, "recent": [serialize_finding(x) for x in findings_list[:5]]})

@api.patch("/findings/<finding_id>")
@jwt_required()
def update_finding(finding_id):
    user = current_user(); item = db.session.scalar(db.select(Finding).where(Finding.id == finding_id, Finding.organization_id == user.organization_id)); payload = request.get_json(silent=True) or {}
    if not item or payload.get("status") not in {"OPEN", "ACKNOWLEDGED", "RESOLVED", "SUPPRESSED"}: return fail("INVALID_REQUEST", "Finding or status is invalid.", 404)
    item.status = payload["status"]; log(user, f"FINDING_{item.status}", "Finding", item.id); db.session.commit(); return ok(serialize_finding(item))

@api.get("/audit-logs")
@jwt_required()
def audit_logs():
    user = current_user(); items = db.session.scalars(db.select(AuditLog).where(AuditLog.organization_id == user.organization_id).order_by(AuditLog.created_at.desc()).limit(100)).all(); return ok([{"action": x.action, "resource_type": x.resource_type, "resource_id": x.resource_id, "created_at": x.created_at.isoformat()} for x in items])

@api.get("/aws/options")
def aws_options():
    regions = [
        "us-east-1", "us-east-2", "us-west-1", "us-west-2",
        "af-south-1", "ap-east-1", "ap-south-1", "ap-south-2",
        "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
        "ap-southeast-1", "ap-southeast-2", "ap-southeast-3",
        "ca-central-1", "ca-west-1", "eu-central-1", "eu-central-2",
        "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1",
        "eu-south-1", "eu-south-2", "il-central-1", "me-central-1",
        "me-south-1", "sa-east-1",
    ]
    return ok({"regions": regions, "services": sorted(SUPPORTED_SERVICES)})

@api.get("/findings/report.pdf")
@jwt_required()
def findings_report():
    user = current_user()
    account_id = request.args.get("account_id")
    scan_id = request.args.get("scan_id")
    query = db.select(Finding).where(Finding.organization_id == user.organization_id).order_by(Finding.severity.desc(), Finding.region, Finding.resource_id)
    if account_id:
        query = query.where(Finding.account_id == account_id)
    if scan_id:
        query = query.where(Finding.scan_id == scan_id)
    findings_list = db.session.scalars(query).all()
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError:
        return fail("PDF_DEPENDENCY_MISSING", "PDF reporting dependency is not installed.", 503)

    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=landscape(A4), rightMargin=12*mm, leftMargin=12*mm, topMargin=12*mm, bottomMargin=12*mm)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("CloudGuard Security Findings Report", styles["Title"]),
        Paragraph(f"Generated for AWS account: {account_id or 'All accounts'}", styles["Normal"]),
        Paragraph(f"Scan ID: {scan_id or 'All scans'}", styles["Normal"]),
        Paragraph(f"Open findings: {sum(1 for item in findings_list if item.status == 'OPEN')} · Total findings: {len(findings_list)}", styles["Normal"]),
        Spacer(1, 8*mm),
    ]
    table_data = [["Severity", "Account", "Region", "Service", "Resource", "Finding", "Status"]]
    for item in findings_list:
        table_data.append([
            item.severity,
            item.account_id,
            item.region,
            item.service,
            item.resource_id,
            item.title,
            item.status,
        ])
    table = Table(table_data, repeatRows=1, colWidths=[20*mm, 24*mm, 24*mm, 28*mm, 42*mm, 75*mm, 22*mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#173134")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F6F7")]),
    ]))
    story.append(table)
    for item in findings_list:
        story.append(Spacer(1, 5*mm))
        story.append(Paragraph(f"{item.title} ({item.rule_id})", styles["Heading3"]))
        story.append(Paragraph(f"<b>Account:</b> {item.account_id} &nbsp; <b>Region:</b> {item.region} &nbsp; <b>Resource:</b> {item.resource_id}", styles["Normal"]))
        story.append(Paragraph(f"<b>Description:</b> {item.description}", styles["Normal"]))
        story.append(Paragraph(f"<b>Remediation:</b> {item.remediation}", styles["Normal"]))
    doc.build(story)
    output.seek(0)
    download_name = f"cloudguard-findings-{scan_id or account_id or 'all'}.pdf"
    return send_file(output, mimetype="application/pdf", as_attachment=True, download_name=download_name)

def require_admin():
    user = current_user()
    if not user or not user.is_admin:
        return None
    return user

@api.get("/admin/summary")
@jwt_required()
def admin_summary():
    if not require_admin():
        return fail("FORBIDDEN", "Administrator access required.", 403)
    return ok({
        "organizations": db.session.scalar(db.select(db.func.count(Organization.id))) or 0,
        "users": db.session.scalar(db.select(db.func.count(User.id))) or 0,
        "connections": db.session.scalar(db.select(db.func.count(AWSConnection.id))) or 0,
        "scans": db.session.scalar(db.select(db.func.count(Scan.id))) or 0,
        "findings": db.session.scalar(db.select(db.func.count(Finding.id))) or 0,
        "connected_accounts": db.session.scalar(db.select(db.func.count(AWSConnection.id)).where(AWSConnection.status == "CONNECTED")) or 0,
    })

@api.get("/admin/users")
@jwt_required()
def admin_users():
    if not require_admin():
        return fail("FORBIDDEN", "Administrator access required.", 403)
    users = db.session.scalars(db.select(User).order_by(User.created_at.desc())).all()
    return ok([{"id": x.id, "email": x.email, "display_name": x.display_name or x.email.split("@")[0], "organization_id": x.organization_id, "role": x.role, "is_admin": x.is_admin, "created_at": x.created_at.isoformat()} for x in users])

@api.patch("/admin/users/<user_id>")
@jwt_required()
def update_admin_user(user_id):
    if not require_admin():
        return fail("FORBIDDEN", "Administrator access required.", 403)
    user = db.session.get(User, user_id)
    if not user:
        return fail("NOT_FOUND", "User not found.", 404)
    payload = request.get_json(silent=True) or {}
    if "is_admin" in payload:
        user.is_admin = bool(payload["is_admin"])
        user.role = "ADMIN" if user.is_admin else "MEMBER"
    db.session.commit()
    return ok({"id": user.id, "email": user.email, "role": user.role, "is_admin": user.is_admin})


@api.get("/internal/aws-diagnostic")
@jwt_required()
def internal_aws_diagnostic():
    """Temporary diagnostic endpoint: checks the host STS identity using a fresh boto3.Session(region_name="us-east-1").

    Returns only:
      - host_sts: "PASS" or "FAIL"
      - account: account id or None
      - arn: arn string or None
      - region: "us-east-1"

    Never logs or returns credentials.
    """
    region = "us-east-1"
    try:
        session = boto3.Session(region_name=region)
        sts = session.client("sts")
        identity = sts.get_caller_identity()
        account = identity.get("Account")
        arn = identity.get("Arn")
        return ok({"host_sts": "PASS", "account": account, "arn": arn, "region": region})
    except Exception:
        # Do not expose exception details or credentials; return a controlled failure response.
        return ok({"host_sts": "FAIL", "account": None, "arn": None, "region": region})
