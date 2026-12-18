import json
import boto3
from botocore.exceptions import ClientError


HOST_ACCOUNT = "595529182661"
HOST_USER = "cloudguard-backend"
CUSTOMER_ACCOUNTS = ["482314592899"]


policy = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudGuardAssumeCustomerRoles",
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": [
                f"arn:aws:iam::{account}:role/CloudGuardSecurityRole"
                for account in CUSTOMER_ACCOUNTS
            ],
        }
    ],
}


if __name__ == "__main__":
    sts = boto3.client("sts")
    identity = sts.get_caller_identity()
    print(f"Current identity: {identity['Arn']} ({identity['Account']})")

    if identity["Account"] != HOST_ACCOUNT:
        raise SystemExit(
            f"Run this using credentials from AWS account {HOST_ACCOUNT} "
            f"and an IAM administrator. Current account: {identity['Account']}"
        )

    iam = boto3.client("iam")
    try:
        iam.put_user_policy(
            UserName=HOST_USER,
            PolicyName="CloudGuardAssumeCustomerRoles",
            PolicyDocument=json.dumps(policy),
        )
        print(f"Added sts:AssumeRole policy to {HOST_USER}")
    except ClientError as exc:
        error = exc.response["Error"]
        raise SystemExit(
            f"Unable to update IAM: {error.get('Code')}: {error.get('Message')}"
        )
