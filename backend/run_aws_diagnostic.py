from app import create_app
import boto3

app = create_app()

with app.app_context():
    region = "us-east-1"
    session = boto3.Session(region_name=region)
    sts = session.client("sts")
    try:
        identity = sts.get_caller_identity()
        account = identity.get("Account")
        arn = identity.get("Arn")
        print("HOST_STS:PASS")
        print(f"Account: {account}")
        print(f"Arn: {arn}")
        print(f"Region: {region}")
    except Exception as e:
        print("HOST_STS:FAIL")
        print(f"Region: {region}")
        raise
