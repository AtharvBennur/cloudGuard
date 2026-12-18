import logging
import re
import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from ..models import Finding
from .aws.base import normalize_region
from .aws.registry import SCANNER_REGISTRY

SEVERITY_DEDUCTIONS = {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SKIPPABLE_SCAN_ERROR_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "AuthFailure",
    "Forbidden",
    "OptInRequired",
    "RequestLimitExceeded",
    "SubscriptionRequiredException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "UnauthorizedException",
    "UnauthorizedOperation",
    "UnsupportedOperation",
}


def classify_aws_error(error):
    if isinstance(error, NoCredentialsError):
        return {"type": "AWS_CREDENTIAL_ERROR", "aws_code": "NoCredentialsError", "message": "The CloudGuard backend has no valid AWS credentials configured. Use AWS SSO/profile or valid environment credentials."}
    if isinstance(error, ClientError):
        error_info = error.response.get("Error", {})
        code = error_info.get("Code")
        if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedException", "Forbidden"}:
            return {"type": "PERMISSION_DENIED", "aws_code": code, "message": error_info.get("Message", str(error))}
        if code in {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"}:
            return {"type": "THROTTLED", "aws_code": code, "message": error_info.get("Message", str(error))}
        if code in {"ExpiredToken", "InvalidClientTokenId", "UnrecognizedClientException"}:
            return {"type": "AUTHENTICATION_ERROR", "aws_code": code, "message": error_info.get("Message", str(error))}
        if code in {"EndpointConnectionError"}:
            return {"type": "AWS_NETWORK_ERROR", "aws_code": code, "message": error_info.get("Message", str(error))}
        if code in {"ParamValidationError", "ValidationError"}:
            return {"type": "AWS_REQUEST_ERROR", "aws_code": code, "message": error_info.get("Message", str(error))}
        return {"type": "AWS_API_ERROR", "aws_code": code, "message": error_info.get("Message", str(error))}
    if isinstance(error, BotoCoreError):
        return {"type": "AWS_API_ERROR", "aws_code": type(error).__name__, "message": str(error)}
    return {"type": "APPLICATION_ERROR", "aws_code": type(error).__name__, "message": str(error)}


def assumed_session(role_arn, external_id, region):
    region = normalize_region(region, "us-east-1")
    default_session = boto3.session.Session()
    if default_session.get_credentials() is None:
        raise NoCredentialsError({"message": "No AWS credentials were found for the CloudGuard backend. Configure AWS SSO/profile or a valid role credential chain."})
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


def finding(scan, connection, rule_id, title, description, severity, service, resource_type, resource_id, remediation, arn=None, resource_region=None):
    region = normalize_region(resource_region or getattr(connection, "region", None), "us-east-1")
    return Finding(
        organization_id=scan.organization_id, scan_id=scan.id, rule_id=rule_id, title=title,
        description=description, severity=severity, service=service, source="CLOUDGUARD_NATIVE",
        resource_type=resource_type, resource_id=resource_id, resource_arn=arn,
        account_id=connection.account_id, region=region, remediation=remediation,
    )

def run_scan(scan, connection, external_id, update):
    import logging
    logger = logging.getLogger(__name__)
    
    # Get region - this is the critical fix: ensure it's normalized
    raw_region = getattr(connection, "region", None)
    region = normalize_region(raw_region, "us-east-1")
    
    logger.info("RUN_SCAN_ENTRY scan_id=%s raw_region=%r normalized=%s", 
                getattr(scan, 'id', None), raw_region, region)
    
    # REUSE SESSION: Don't call verify_connection inside the loop
    # The caller should pass an already-authenticated session
    # For backward compatibility, if session not provided, create one
    session = getattr(connection, 'session', None)
    if session is None:
        logger.info("RUN_SCAN creating new session for region=%s", region)
        session = verify_connection(connection.role_arn, connection.account_id, external_id, region)
    else:
        logger.info("RUN_SCAN reusing provided session")
    
    results = []
    selected_services = set(getattr(connection, "selected_services", []) or [])
    scanners = [
        scanner_cls
        for scanner_cls in SCANNER_REGISTRY.values()
        if not selected_services or scanner_cls.service_name in selected_services
    ]
    total = len(scanners) or 1
    
    for index, scanner_cls in enumerate(scanners, start=1):
        try:
            scanner = scanner_cls()
            update(int((index / total) * 90), f"Scanning {scanner.service_name}")
            resources = scanner.discover_resources(session, region)
            if not resources:
                service_findings = scanner.scan(session, None, scan, connection)
                results.extend(service_findings)
                continue
            for resource in resources:
                resource_region = normalize_region(getattr(resource, "region", None), "global")
                logger.info(
                    "SCAN_CONTEXT scan_id=%s service=%s region=%s resource_id=%s",
                    getattr(scan, "id", None),
                    getattr(resource, "service", scanner.service_name),
                    resource_region,
                    getattr(resource, "resource_id", None),
                )
                findings = scanner.scan_resource(session, resource, scan, connection)
                results.extend(findings)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if code in SKIPPABLE_SCAN_ERROR_CODES:
                logger.warning(
                    "SCAN_SKIPPED scan_id=%s service=%s region=%s aws_code=%s",
                    getattr(scan, "id", None),
                    getattr(scanner, "service_name", scanner_cls.__name__),
                    region,
                    code,
                )
                continue
            raise
        except Exception:
            raise
    
    update(100, "Scan completed")
    return results


def score(findings):
    return max(0, 100 - sum(SEVERITY_DEDUCTIONS.get(item.severity, 0) for item in findings))
