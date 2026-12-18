import sys
import os
from pathlib import Path
from dotenv import load_dotenv
sys.path.insert(0, '.')

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")

class DevConfig:
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        "sqlite:///C:/Users/athar/OneDrive/Documents/CloudGuard/backend/instance/cloudguard.db",
    ).replace("postgres://", "postgresql+psycopg://")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-only-change-me")
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
    JWT_ACCESS_TOKEN_EXPIRES = False
    AWS_DEFAULT_REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    CLOUDGUARD_AWS_ACCOUNT_ID = os.getenv("CLOUDGUARD_AWS_ACCOUNT_ID", "")
    CLOUDGUARD_ROLE_NAME = os.getenv("CLOUDGUARD_ROLE_NAME", "CloudGuardSecurityRole")
    CLOUDGUARD_ADMIN_EMAILS = os.getenv("CLOUDGUARD_ADMIN_EMAILS", "")

from app import create_app
app = create_app(DevConfig)

if __name__ == '__main__':
    app.run(debug=False, host='127.0.0.1', port=5000)
