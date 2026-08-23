import sys
sys.path.insert(0, '.')

class DevConfig:
    SQLALCHEMY_DATABASE_URI = 'sqlite:///C:/Users/athar/OneDrive/Documents/CloudGuard/backend/instance/cloudguard.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_SECRET_KEY = 'dev'
    SECRET_KEY = 'dev'
    AWS_DEFAULT_REGION = 'us-east-1'
    CLOUDGUARD_AWS_ACCOUNT_ID = ''
    CLOUDGUARD_ROLE_NAME = 'CloudGuardSecurityRole'

from app import create_app
app = create_app(DevConfig)

if __name__ == '__main__':
    app.run(debug=False, host='127.0.0.1', port=5000)
