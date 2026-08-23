from app import create_app
from app.models import AWSConnection, Scan, Finding
from app.routes.api import execute_scan
import boto3
from botocore.exceptions import ClientError

from app.extensions import db

app = create_app()

with app.app_context():
    target_account = "482314592899"
    # 1) Host STS check
    host_region = "us-east-1"
    host_session = boto3.Session(region_name=host_region)
    sts = host_session.client("sts")
    try:
        host_identity = sts.get_caller_identity()
        host_account = host_identity.get("Account")
        host_arn = host_identity.get("Arn")
        host_ok = (host_account == "595529182661") and ("cloudguard-backend" in (host_arn or ""))
        print(f"HOST STS: {'PASS' if host_ok else 'FAIL'}")
        print(f"HostAccount: {host_account}")
        print(f"HostArn: {host_arn}")
    except Exception as e:
        print("HOST STS: FAIL")
        print(f"HostErrorType: {type(e).__name__}")
        print(f"HostMessage: {str(e)}")
        raise

    # 2) Locate AWSConnection for the customer account
    conn = db.session.scalar(db.select(AWSConnection).where(AWSConnection.account_id == target_account))
    if not conn:
        print("CUSTOMER ASSUMEROLE: FAIL")
        print("AWS_ERROR_CODE: NOT_FOUND")
        print("AWS_ERROR_MESSAGE: No AWSConnection found for account")
        print(f"CUSTOMER ROLE ARN: arn:aws:iam::{target_account}:role/CloudGuardSecurityRole")
        print(f"CUSTOMER ACCOUNT: {target_account}")
        print("ROOT CAUSE: No connection record in application DB for the provided account.")
        raise SystemExit(1)

    role_arn = conn.role_arn or f"arn:aws:iam::{target_account}:role/CloudGuardSecurityRole"
    # external_id present on the connection but DO NOT print it
    external_id = conn.external_id

    # 3) Attempt AssumeRole using the connection's ExternalId if present
    try:
        host_sts = host_session.client('sts')
        if external_id:
            response = host_sts.assume_role(RoleArn=role_arn, RoleSessionName='cloudguard-customer-run', ExternalId=external_id)
        else:
            response = host_sts.assume_role(RoleArn=role_arn, RoleSessionName='cloudguard-customer-run')
        creds = response['Credentials']
        assumed = boto3.Session(
            aws_access_key_id=creds['AccessKeyId'],
            aws_secret_access_key=creds['SecretAccessKey'],
            aws_session_token=creds['SessionToken'],
            region_name=host_region,
        )
        identity = assumed.client('sts').get_caller_identity()
        cust_account = identity.get('Account')
        cust_arn = identity.get('Arn')
        ok = (cust_account == target_account)
        print(f"CUSTOMER ASSUMEROLE: {'PASS' if ok else 'FAIL'}")
        print(f"CustomerAccount: {cust_account}")
        print(f"CustomerArn: {cust_arn}")
    except ClientError as e:
        err = e.response.get('Error', {})
        code = err.get('Code')
        message = err.get('Message')
        print("CUSTOMER ASSUMEROLE: FAIL")
        print(f"AWS_ERROR_CODE: {code}")
        print(f"AWS_ERROR_MESSAGE: {message}")
        print(f"CUSTOMER ROLE ARN: {role_arn}")
        print(f"CUSTOMER ACCOUNT: {target_account}")
        print("ROOT CAUSE: AssumeRole was denied or failed. See AWS error code/message above.")
        raise SystemExit(1)
    except Exception as e:
        print("CUSTOMER ASSUMEROLE: FAIL")
        print(f"ErrorType: {type(e).__name__}")
        print(f"Message: {str(e)}")
        raise

    # 4) If AssumeRole succeeded, run a real scan using the application's scan runner
    try:
        # create a Scan record
        scan = Scan(organization_id=conn.organization_id, connection_id=conn.id)
        db.session.add(scan); db.session.commit()
        print("REAL SCAN: STARTED")
        # run execute_scan synchronously
        execute_scan(app, scan.id, conn.id, conn.organization_id)
        # reload scan status
        scan = db.session.get(Scan, scan.id)
        if scan.status == 'COMPLETED':
            print("REAL SCAN: PASS")
            # show some findings summary (do not print sensitive details)
            count = db.session.scalar(db.select(db.func.count()).select_from(Finding).where(Finding.scan_id == scan.id))
            print(f"FINDINGS_COUNT: {count}")
        else:
            print("REAL SCAN: FAIL")
            print(f"SCAN_STATUS: {scan.status}")
            print(f"SCAN_ERROR: {scan.error}")
    except Exception as e:
        print("REAL SCAN: FAIL")
        print(f"ErrorType: {type(e).__name__}")
        print(f"Message: {str(e)}")
        raise
