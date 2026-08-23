# AWS account and role setup

CloudGuard does not collect or store customer access keys. The backend uses its own AWS identity to call STS, then assumes a read-only role in each connected customer account.

## 1. Identify the CloudGuard account

Run this with an AWS CLI profile belonging to the account that hosts the CloudGuard API:

```powershell
aws sts get-caller-identity --query Account --output text
```

Use the returned 12-digit value for `CLOUDGUARD_AWS_ACCOUNT_ID`. The identity running the backend must be allowed to call `sts:AssumeRole` on the customer role ARNs. On AWS-managed hosting, prefer an attached task, instance, or workload role. For Render or local development, use a dedicated IAM principal or supported OIDC integration with only the required STS permission.

For local development, configure credentials through the AWS CLI rather than putting keys in `.env`:

```powershell
aws configure sso
aws sso login --profile cloudguard
$env:AWS_PROFILE = "cloudguard"
aws sts get-caller-identity
```

The selected identity must also have `sts:GetCallerIdentity` permission. For a hosted deployment, set the equivalent host identity in the platform's secret manager; never use a customer's credentials for the CloudGuard service.

## 2. Configure the CloudGuard backend

Copy `backend/.env.example` to `backend/.env` and set:

```dotenv
AWS_DEFAULT_REGION=us-east-1
CLOUDGUARD_AWS_ACCOUNT_ID=123456789012
CLOUDGUARD_ROLE_NAME=CloudGuardSecurityRole
```

Generate long random values for `SECRET_KEY` and `JWT_SECRET_KEY`. Do not commit `backend/.env`. Render uses the same values as secret environment variables in `render.yaml`; its `CLOUDGUARD_AWS_ACCOUNT_ID` must be the hosting account ID, not a customer account ID.

## 3. Onboard each customer account

1. Sign in to CloudGuard and start **Add AWS account**.
2. Enter the customer's 12-digit account ID and scan region.
3. Download the generated CloudFormation template. It contains a unique external ID for that connection.
4. In the customer account, deploy the template as a CloudFormation stack. The deploying principal needs permission to create the IAM role and policy described by the template.
5. Copy the stack output `RoleArn` into CloudGuard and verify the connection.

For a manual deployment, use `infrastructure/cloudguard-role.yaml`, supply the CloudGuard hosting account ID and a unique external ID of at least 16 characters, then copy its `RoleArn` output. The role name must remain `CloudGuardSecurityRole` unless the backend configuration and template are changed together.

CloudGuard verifies the role with `sts:AssumeRole` and `sts:GetCallerIdentity`. The returned account ID, role name, and role ARN must match the submitted connection before it is marked `CONNECTED`.

## Credential rules

- Never request, paste, or store customer `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, or session tokens in CloudGuard.
- Keep local credentials in AWS CLI profiles, SSO, or the platform credential store.
- Rotate or revoke the CloudGuard host identity through IAM if it is exposed.
- Remove a customer connection and delete its CloudFormation role when access should end.