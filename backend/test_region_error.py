"""
Direct test to capture the actual region error in the scan flow
"""
import sys
sys.path.insert(0, 'C:/Users/athar/OneDrive/Documents/CloudGuard/backend')

from unittest.mock import MagicMock, patch
from types import SimpleNamespace

# Test 1: Test normalize_region with None
print("=" * 60)
print("Test 1: normalize_region with None")
print("=" * 60)
from app.services.aws.base import normalize_region
result = normalize_region(None, "us-east-1")
print(f"normalize_region(None, 'us-east-1') = '{result}'")
print(f"Type: {type(result)}")
print()

# Test 2: Test DiscoveredResource with None region
print("=" * 60)
print("Test 2: DiscoveredResource with None region")
print("=" * 60)
from app.services.aws.base import DiscoveredResource
resource = DiscoveredResource("S3", None, "bucket-name", "AWS::S3::Bucket")
print(f"resource.region = '{resource.region}'")
print(f"Type: {type(resource.region)}")
print()

# Test 3: Test what happens when connection.region is None
print("=" * 60)
print("Test 3: Test getattr with None region")
print("=" * 60)
connection = SimpleNamespace(account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/CloudGuardSecurityRole", external_id="test-external", region=None)
region_value = getattr(connection, "region", None)
print(f"connection.region = {connection.region}")
print(f"getattr(connection, 'region', None) = {region_value}")
normalized = normalize_region(region_value, "us-east-1")
print(f"normalize_region({region_value}, 'us-east-1') = '{normalized}'")
print()

# Test 4: Test what happens with empty string
print("=" * 60)
print("Test 4: Test with empty string")
print("=" * 60)
connection2 = SimpleNamespace(account_id="123456789012", role_arn="arn:aws:iam::123456789012:role/CloudGuardSecurityRole", external_id="test-external", region="")
region_value2 = getattr(connection2, "region", None)
print(f"connection.region = '{connection2.region}'")
normalized2 = normalize_region(region_value2, "us-east-1")
print(f"normalize_region('{region_value2}', 'us-east-1') = '{normalized2}'")
print()

# Test 5: Test calling boto3.client with normalized region
print("=" * 60)
print("Test 5: Test boto3 client creation")
print("=" * 60)
import boto3
from botocore.exceptions import ClientError

# Test with a valid region
try:
    session = boto3.Session(region_name="us-east-1")
    client = session.client("ec2", region_name="us-east-1")
    print("Valid region 'us-east-1': OK")
except Exception as e:
    print(f"Valid region 'us-east-1': FAILED - {e}")

# Test with the normalized region value
try:
    session = boto3.Session()
    client = session.client("ec2", region_name=normalized)
    print(f"Normalized region '{normalized}': OK")
except ClientError as e:
    print(f"Normalized region '{normalized}': ClientError - {e.response['Error']['Code']}: {e.response['Error']['Message']}")
except Exception as e:
    print(f"Normalized region '{normalized}': Error - {type(e).__name__}: {e}")

print()
print("=" * 60)
print("SUMMARY: The actual error from the application should match one of these test patterns")
print("=" * 60)