import os


class Config:
    database_url = os.getenv("DATABASE_URL", "sqlite:///cloudguard.db").replace("postgres://", "postgresql+psycopg://")
    if database_url.startswith("postgresql") and "sslmode=" not in database_url:
        separator = "&" if "?" in database_url else "?"
        database_url = f"{database_url}{separator}sslmode=require"
    SQLALCHEMY_DATABASE_URI = database_url
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-only-change-me")
    JWT_ACCESS_TOKEN_EXPIRES = False
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
    AWS_DEFAULT_REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    CLOUDGUARD_AWS_ACCOUNT_ID = os.getenv("CLOUDGUARD_AWS_ACCOUNT_ID", "")
    CLOUDGUARD_ROLE_NAME = os.getenv("CLOUDGUARD_ROLE_NAME", "CloudGuardSecurityRole")
    CLOUDGUARD_EXTERNAL_ID = os.getenv("CLOUDGUARD_EXTERNAL_ID", "")
    CLOUDGUARD_ADMIN_EMAILS = os.getenv("CLOUDGUARD_ADMIN_EMAILS", "")
