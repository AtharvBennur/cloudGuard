# CloudGuard

CloudGuard is an AWS security posture management application that discovers common cloud security risks through read-only, cross-account access. It provides a React operations dashboard backed by a Flask REST API, JWT authentication, PostgreSQL-compatible persistence, AWS STS role verification, and a background scan worker.

## Live deployment

- **Application:** https://cloudguard-web-ochre.vercel.app
- **API:** https://cloudguard-api.vercel.app
- **API health:** https://cloudguard-api.vercel.app/health
- **API readiness:** https://cloudguard-api.vercel.app/ready

The central security model is deliberately credentialless from the customer's perspective: CloudGuard never asks for or stores a customer's AWS access key. The backend uses its own AWS identity to call STS and assumes a least-privilege `CloudGuardSecurityRole` deployed in the customer account with a unique external ID.

## What the application does

CloudGuard currently supports the following workflow:

1. A user registers an organization or signs in with JWT authentication.
2. The user starts an AWS connection and enters a 12-digit customer account ID and region.
3. The API generates a unique external ID and returns a CloudFormation template.
4. The user deploys that template in the customer AWS account.
5. The user submits the resulting role ARN.
6. The backend validates the ARN, calls `sts:AssumeRole` with the exact external ID, and verifies the assumed account and role identity.
7. A verified connection can be scanned through AWS control-plane APIs.
8. Findings are stored, deduplicated by account/region/rule/resource identity, and used to calculate the security score.
9. The dashboard shows severity totals, open findings, score, connected accounts, recent signals, assets, audit activity, and scan progress.

## Main features

### Authentication and organizations

- Email and password registration.
- Password hashing with Werkzeug.
- JWT-based access tokens.
- Organization-scoped users, connections, scans, findings, and audit logs.
- Authenticated API requests use `Authorization: Bearer <token>`.

### AWS account connections

- Generates a unique external ID per connection.
- Produces a downloadable CloudFormation role template.
- Requires the role name `CloudGuardSecurityRole` by default.
- Validates account IDs and role ARN structure before making AWS calls.
- Verifies the assumed account ID and assumed-role ARN.
- Displays the connected account ID, role ARN, region, status, and verification time in the UI.

### Security scanning

The scanner currently checks:

- S3 public access block configuration.
- S3 default encryption.
- Security groups exposing SSH, RDP, or common database ports to `0.0.0.0/0`.
- IAM users without MFA devices.
- CloudTrail presence.

Scans discover enabled AWS regions through `ec2:DescribeRegions` and run the direct scanners in each region. They report queued, running, completed, or failed states with progress and stage text. Per-service coverage records distinguish completed checks from permission failures. A second scan cannot be started for the same connection while an existing scan is queued or running.

### Findings, score, and assets

Findings are identified by:

```text
AWS account + region + rule ID + resource ID
```

When a later scan sees an existing finding, CloudGuard updates that finding instead of creating another copy. This keeps repeated scans from inflating the dashboard. Findings can be filtered by severity or service and searched by title, resource ID, or resource ARN.

The score starts at 100 and applies these deductions:

| Severity | Deduction |
| --- | ---: |
| Critical | 8 |
| High | 5 |
| Medium | 3 |
| Low | 1 |

The score never goes below 0. The Assets view presents unique resources derived from scan findings and shows the number of open findings associated with each resource.

### Dashboard tools

- Security score and latest scan status.
- Synchronized Critical, High, Medium, Open Findings, and AWS Accounts metrics.
- Findings grouped by service.
- Recent finding signals.
- Search control for findings.
- Notification panel backed by audit-log activity.
- AWS connection inventory.
- Discovered asset inventory.
- Transparent per-service scan coverage and enabled-region discovery.

## Repository layout

```text
backend/
	run.py                       Flask development entry point
	requirements.txt             Python dependencies
	app/
		__init__.py                Application factory and extensions
		config.py                  Environment-backed configuration
		extensions.py              Database, JWT, migration, and CORS setup
		models/                    SQLAlchemy models
		routes/api.py              Authentication and REST API routes
		services/scanner.py        STS verification and AWS scanner rules
		services/aws/base.py       Shared scanner resource contract
		services/aws/registry.py   Extensible scanner registry and service catalog
		services/aws/service_discovery.py  Region and resource discovery
	migrations/                  Alembic/Flask-Migrate migrations
	tests/                       Backend tests
frontend/
	src/App.tsx                  React application and views
	src/index.css                Application styling
	.env.example                 Vite API URL template
infrastructure/
	cloudguard-role.yaml         Static customer IAM role template
	scanner-stack.yaml            Supporting infrastructure template
docs/
	api.md                       API overview
	architecture.md              System design and limitations
	aws-role.md                  AWS onboarding and credential rules
	deployment.md                Local and Render deployment notes
render.yaml                    Render services and database definition
```

## Local development

### Prerequisites

- Python 3.11 or newer.
- Node.js and npm.
- AWS CLI configured with an identity for the account hosting the backend.
- PostgreSQL for realistic local persistence, or SQLite for a quick disposable test.

### Backend environment

Copy the template:

```powershell
Copy-Item backend/.env.example backend/.env
```

The important settings are:

```dotenv
DATABASE_URL=postgresql+psycopg://cloudguard:password@localhost:5432/cloudguard
SECRET_KEY=long-random-application-secret
JWT_SECRET_KEY=different-long-random-jwt-secret
AWS_DEFAULT_REGION=us-east-1
CLOUDGUARD_AWS_ACCOUNT_ID=000000000000
CLOUDGUARD_ROLE_NAME=CloudGuardSecurityRole
```

`CLOUDGUARD_AWS_ACCOUNT_ID` is the AWS account hosting the CloudGuard backend. It is not the customer account being scanned.

For a quick local test without PostgreSQL, use a process-level SQLite override:

```powershell
cd backend
$env:DATABASE_URL = 'sqlite:///cloudguard.db'
flask --app run.py db upgrade
python run.py
```

Do not commit `.env` files. Both backend and frontend ignore rules preserve `.env.example` while excluding real environment files.

### AWS credentials

Prefer AWS IAM Identity Center/SSO or an AWS profile for local work:

```powershell
aws configure sso
aws sso login --profile cloudguard
$env:AWS_PROFILE = 'cloudguard'
aws sts get-caller-identity
```

The backend identity needs permission to call `sts:GetCallerIdentity` and `sts:AssumeRole` on customer roles. Long-lived access keys can be used for local testing through the AWS credential chain, but they should not be committed to `.env` or shared. Customer credentials must never be placed in CloudGuard.

### Start the services

From the repository root:

```powershell
cd backend
pip install -r requirements.txt
flask --app run.py db upgrade
python run.py
```

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

The default URLs are:

- Frontend: `http://127.0.0.1:5173/`
- Backend health: `http://127.0.0.1:5000/health`
- Backend readiness: `http://127.0.0.1:5000/ready`

Set `frontend/.env` when the API is hosted elsewhere:

```dotenv
VITE_API_URL=http://localhost:5000/api
```

## AWS onboarding

1. Sign in to CloudGuard.
2. Open **AWS connections** and choose **Add AWS account**.
3. Enter the customer's 12-digit account ID and scan region.
4. Download the generated `cloudguard-role.yaml` file.
5. Sign in to the customer AWS account.
6. Create a CloudFormation stack from the downloaded template.
7. Wait for `CREATE_COMPLETE`.
8. Copy the stack output `RoleArn`.
9. Paste the ARN into CloudGuard and run verification.
10. Confirm that the connection shows `CONNECTED` and the expected account ID.

The generated trust policy allows the CloudGuard hosting account to assume the role only when the exact generated external ID is supplied. The customer-side policy is read-only and is limited to the scanner's current AWS API calls.

## API overview

All responses use this envelope:

```json
{
	"success": true,
	"data": {},
	"error": null
}
```

Public routes:

- `POST /api/auth/register`
- `POST /api/auth/login`

Authenticated routes include:

- `GET /api/auth/me`
- `POST /api/auth/logout`
- `POST /api/aws-connections/prepare`
- `GET /api/aws-connections`
- `GET /api/aws-connections/<id>`
- `GET /api/aws-connections/<id>/template`
- `POST /api/aws-connections/verify`
- `POST /api/aws-connections/<id>/reverify`
- `POST /api/aws-connections/<id>/disconnect`
- `POST /api/scans`
- `GET /api/scans`
- `GET /api/scans/<id>`
- `GET /api/findings?severity=HIGH&service=EC2&search=ssh`
- `PATCH /api/findings/<id>`
- `GET /api/assets`
- `GET /api/dashboard`
- `GET /api/audit-logs`
- `GET /api/coverage`
- `GET /api/scans/<id>/coverage`

## Testing and quality checks

Run backend tests from the repository root:

```powershell
$env:PYTHONPATH = (Resolve-Path backend).Path
pytest -q backend/tests
```

Build and typecheck the frontend:

```powershell
cd frontend
npm run build
```

The backend test suite covers AWS ARN validation, CloudFormation output, and score calculation. The frontend build runs TypeScript checking before producing the Vite bundle.

## Deployment

`render.yaml` defines:

- A Python web service for the Flask API.
- A PostgreSQL database named `cloudguard-db`.
- A static frontend service.
- Generated Render values for `SECRET_KEY` and `JWT_SECRET_KEY`.

For production, use Render's secret environment settings or an AWS workload identity for the backend AWS identity. Use the internal Render database connection string for the API. Set `VITE_API_URL` to the public API URL during the frontend build.

## Security boundaries and current limitations

- Customer AWS access keys are not requested, stored, logged, or returned by the API.
- Temporary STS credentials are held in memory for the scan session.
- Organization filters are applied to resource queries.
- The scanner is read-only; remediation endpoints are not enabled.
- `.env` files are ignored and must remain local or managed by a deployment secret store.
- The local scan worker uses a background thread. A production multi-process deployment should move scan execution to a durable worker or the planned Lambda/EventBridge path before enabling scheduled scans.
- The current asset inventory is derived from findings; resources with no finding are not yet represented.
- Search currently targets findings rather than all application entities.
- CloudGuard does not enable or use Security Hub, GuardDuty, Inspector, Macie, or AWS Config. AWS does not expose one universal read-only API for every service, so unsupported service coverage is reported honestly rather than implied.

## Additional documentation

- [Architecture](docs/architecture.md)
- [AWS role onboarding](docs/aws-role.md)
- [API contract](docs/api.md)
- [Deployment](docs/deployment.md)
- [Security notes](docs/security.md)