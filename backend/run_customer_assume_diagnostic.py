from app import create_app
import sys
import boto3
from botocore.exceptions import ClientError

if len(sys.argv) < 3:
    print("Usage: python run_customer_assume_diagnostic.py <role_arn> <account_id> [external_id]")
    sys.exit(2)

role_arn = sys.argv[1]
account_id = sys.argv[2]
external_id = sys.argv[3] if len(sys.argv) > 3 else None

app = create_app()

with app.app_context():
    region = "us-east-1"
    session = boto3.Session(region_name=region)
    sts = session.client("sts")
    try:
        # Call assume_role, include ExternalId only if provided and non-empty
        if external_id:
            response = sts.assume_role(RoleArn=role_arn, RoleSessionName="cloudguard-customer-test", ExternalId=external_id)
        else:
            response = sts.assume_role(RoleArn=role_arn, RoleSessionName="cloudguard-customer-test")
        creds = response["Credentials"]
        assumed = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        )
        identity = assumed.client("sts").get_caller_identity()
        acct = identity.get("Account")
        arn = identity.get("Arn")
        print("CUSTOMER_ASSUME_ROLE:PASS")
        print(f"Account: {acct}")
        print(f"Arn: {arn}")
        print(f"Region: {region}")
    except ClientError as e:
        err = e.response.get("Error", {})
        code = err.get("Code")
        message = err.get("Message")
        print("CUSTOMER_ASSUME_ROLE:FAIL")
        print(f"AwsErrorCode: {code}")
        print(f"AwsMessage: {message}")
    except Exception as e:
        print("CUSTOMER_ASSUME_ROLE:FAIL")
        print(f"ErrorType: {type(e).__name__}")
        print(f"Message: {str(e)}")
        raise
