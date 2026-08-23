# Security notes

Passwords are hashed with Werkzeug. AWS temporary credentials are never stored in PostgreSQL, findings, logs, or API responses. All resource queries are constrained by organization ID. Remediation endpoints are intentionally not enabled in this milestone; no customer infrastructure mutation occurs.