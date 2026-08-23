import os


class Config:
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", "sqlite:///cloudguard.db").replace("postgres://", "postgresql+psycopg://")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-only-change-me")
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
    AWS_DEFAULT_REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    CLOUDGUARD_AWS_ACCOUNT_ID = os.getenv("CLOUDGUARD_AWS_ACCOUNT_ID", "")
    CLOUDGUARD_ROLE_NAME = os.getenv("CLOUDGUARD_ROLE_NAME", "CloudGuardSecurityRole")
    CLOUDGUARD_EXTERNAL_ID = os.getenv("CLOUDGUARD_EXTERNAL_ID", "")
