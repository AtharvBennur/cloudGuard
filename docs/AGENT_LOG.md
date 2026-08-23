# CloudGuard Agent Log

## 2026-08-23 — Missing-region application error

Error:
Application error: 'region'

Root cause:
The scan path could produce a resource or finding without a normalized region value. Global services must use `region="global"`, and all discovered resources/finding payloads must carry an explicit region.

Files involved:
- backend/app/services/aws/base.py
- backend/app/services/aws/scanners/common.py
- backend/app/services/scanner.py
- backend/app/routes/api.py

Fix applied:
Added a central `normalize_region()` helper, enforced region normalization in `DiscoveredResource`, normalized finding persistence, and added `SCAN_CONTEXT` logging around resource iteration to expose the exact service/region/resource responsible for any future failure.

Test result:
`cd C:\Users\athar\OneDrive\Documents\CloudGuard\backend; python -m pytest tests/test_scanner_registry.py tests/test_cloudformation.py -q`
Passed: 6/6

Current status:
IN PROGRESS — app restart and live AWS validation pending.

Next action:
Restart the backend and frontend, confirm the app boots cleanly, then run a live scan with valid AWS credentials.

## 2026-08-23 — Invalid AWS backend credentials

Error:
`InvalidClientTokenId` / backend credential misconfiguration while validating live AWS calls.

Root cause:
The backend was configured with stale or invalid static AWS access keys; live AssumeRole validation failed before the scanner could run.

Files involved:
- backend/.env
- backend/app/services/scanner.py
- backend/app/routes/api.py

Fix applied:
Removed stale embedded AWS static keys from the backend environment and ensured the app reports the real backend credential problem rather than masking it as a generic IAM role permission issue.

Test result:
Targeted backend tests passed; live AWS validation requires a valid AWS profile/SSO/role identity in the runtime environment.

Current status:
READY FOR REAL AWS VALIDATION

Next action:
Reconfigure the backend with a valid AWS credential chain, start the app, and run a real scan.

## 2026-08-23 — Post-fix restart validation

Error:
None; verified application startup and runtime logging after the region fix.

Root cause:
The original issue was a missing/unnormalized `region` value in the scan lifecycle, not an IAM permission problem.

Files involved:
- backend/app/__init__.py
- backend/app/services/aws/base.py
- backend/app/services/scanner.py
- backend/app/routes/api.py
- docs/AGENT_LOG.md
- logs/cloudguard.log

Fix applied:
Normalized region handling for global and regional services, added runtime logger configuration to the project-root `logs/cloudguard.log`, and restarted the backend/frontend successfully.

Test result:
Backend health and readiness returned 200; frontend dev server responded successfully on port 5173.

Current status:
FIXED FOR APPLICATION LAYER; real AWS scan still depends on valid backend AWS identity and customer role configuration.

Next action:
Use a valid CloudGuard AWS profile/SSO/AssumeRole credential chain and run a live AWS scan to validate end-to-end results.

## 2026-08-23 — Hardcoded customer account examples removed

Issue:
The repository still contained a few example AWS account IDs and sample values in local config, docs, and onboarding placeholders, which could be mistaken for real customer data during review.

Root cause:
The project had drifted toward a dynamic connection flow, but some examples still used a single apparent AWS account ID in examples and the frontend modal placeholders.

Files involved:
- backend/.env
- backend/.env.example
- README.md
- docs/aws-role.md
- frontend/src/App.tsx
- backend/tests/test_aws_validation.py
- backend/tests/test_cloudformation.py
- backend/tests/test_score.py

Fix applied:
Replaced sample customer account IDs with neutral placeholders (`000000000000`) and clarified that the hosting CloudGuard account ID is environment-specific, while customer accounts are entered at runtime and never hardcoded into the source tree.

Current status:
CLEAN — examples use neutral placeholders and runtime AWS config remains externalized from the repository.

Next action:
Keep the CloudGuard host identity and customer connection data in environment variables or database records only; never commit real AWS account IDs or credentials.

## 2026-08-23 — CloudFormation generator and codebase update

What changed:
- The CloudFormation generator used by the UI (backend/app/routes/api.py:_cloudformation_template) was updated so the generated template contains exactly one parameter (ExternalId) and hardcodes the CloudGuard principal to arn:aws:iam::595529182661:root. The template requires sts:ExternalId via !Ref ExternalId and outputs RoleArn.
- The repository infrastructure template file (infrastructure/cloudguard-role.yaml) was updated to match the same required template shape for reference and testing.

CloudFormation template validation (code-only):
- Parameter: ExternalId (Type=String, NoEcho=true, MinLength=16, Description provided)
- No CloudGuardAccountId parameter exists in the generated template
- No Default for ExternalId
- Principal uses arn:aws:iam::595529182661:root
- Trust policy requires sts:ExternalId: !Ref ExternalId
- Role name: CloudGuardSecurityRole
- Outputs: RoleArn

AWS calls and deployments:
- No AWS API calls, AssumeRole tests, or CloudFormation deployments were executed as part of these changes.

Restart status (local validation):
- Backend: restarted and /health returned {"status":"ok"}
- Frontend: restarted and dev server responded on port 5173

Notes:
- Error-handling improvements previously applied were preserved: AWS ClientError and NoCredentialsError are reported with their real AWS codes/messages when relevant, and are not universally mapped to a generic "backend credentials invalid" message.
- No secrets, ExternalId values, or AWS credentials were written into logs or files.

