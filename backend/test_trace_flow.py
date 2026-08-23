"""
Full trace through the scan flow to find KeyError: 'region'
"""
import sys
sys.path.insert(0, 'C:/Users/athar/OneDrive/Documents/CloudGuard/backend')

from unittest.mock import MagicMock, patch
from types import SimpleNamespace
import traceback as tb

print("=" * 60)
print("FULL TRACE OF SCAN FLOW")
print("=" * 60)

# Import modules
from app.services.scanner import run_scan, verify_connection, assumed_session, SCANNER_REGISTRY
from app.services.aws.base import normalize_region, DiscoveredResource

# Test data - simulating a real scan
mock_scan = SimpleNamespace(
    id="test-scan-123",
    organization_id="org-123"
)

mock_connection = SimpleNamespace(
    role_arn="arn:aws:iam::482314592899:role/CloudGuardSecurityRole",
    account_id="482314592899", 
    external_id="test-external-id",
    region="us-east-1"  # This is the connection region
)

# Create a minimal mock for the session
def make_mock_session():
    mock_session = MagicMock()
    
    # Mock STS
    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": "482314592899",
        "Arn": "arn:aws:sts::482314592899:assumed-role/CloudGuardSecurityRole/test"
    }
    
    # Mock EC2 for describe_regions
    mock_ec2 = MagicMock()
    mock_ec2.describe_regions.return_value = {
        "Regions": [{"RegionName": "us-east-1"}, {"RegionName": "us-west-2"}]
    }
    
    # Set up client to return appropriate mock based on service name
    def get_client(service, region_name=None):
        if service == "sts":
            return mock_sts
        elif service == "ec2":
            return mock_ec2
        return MagicMock()
    
    mock_session.client.side_effect = get_client
    return mock_session

# Test 1: Normalize region behavior
print("\n1. Testing normalize_region:")
print(f"   normalize_region(None, 'us-east-1') = '{normalize_region(None, 'us-east-1')}'")
print(f"   normalize_region('', 'us-east-1') = '{normalize_region('', 'us-east-1')}'")
print(f"   normalize_region('us-east-1', 'us-east-1') = '{normalize_region('us-east-1', 'us-east-1')}'")

# Test 2: Test verify_connection
print("\n2. Testing verify_connection:")
with patch('app.services.scanner.assumed_session') as mock_assumed:
    mock_assumed.return_value = make_mock_session()
    try:
        session = verify_connection(
            mock_connection.role_arn,
            mock_connection.account_id,
            mock_connection.external_id,
            mock_connection.region
        )
        print(f"   verify_connection succeeded: {type(session)}")
    except Exception as e:
        print(f"   verify_connection failed: {type(e).__name__}: {e}")

# Test 3: Test run_scan with real scanners but mocked AWS
print("\n3. Testing run_scan with mocked AWS:")
print(f"   Number of scanners: {len(SCANNER_REGISTRY)}")
print(f"   Scanner names: {list(SCANNER_REGISTRY.keys())[:5]}...")

# Create mock session
mock_session = make_mock_session()

# Mock the scanners to avoid real AWS calls
original_discover = {}
original_scan = {}
for name, scanner_cls in SCANNER_REGISTRY.items():
    original_discover[name] = scanner_cls.discover_resources
    original_scan[name] = scanner_cls.scan_resource
    
    # Replace with mock
    scanner_cls.discover_resources = lambda self, session, region: []
    scanner_cls.scan_resource = lambda self, session, resource, scan, connection: []

try:
    results = run_scan(
        mock_scan, 
        mock_connection, 
        "test-external-id", 
        lambda p, s: None
    )
    print(f"   run_scan succeeded: {len(results)} results")
except KeyError as e:
    print(f"   KeyError: {e}")
    tb.print_exc()
except Exception as e:
    print(f"   Exception: {type(e).__name__}: {e}")
    tb.print_exc()

# Restore original methods
for name, scanner_cls in SCANNER_REGISTRY.items():
    if name in original_discover:
        scanner_cls.discover_resources = original_discover[name]
    if name in original_scan:
        scanner_cls.scan_resource = original_scan[name]

# Test 4: What if connection.region is None?
print("\n4. Testing with connection.region = None:")
mock_connection_no_region = SimpleNamespace(
    role_arn="arn:aws:iam::482314592899:role/CloudGuardSecurityRole",
    account_id="482314592899",
    external_id="test-external-id",
    region=None
)

with patch('app.services.scanner.assumed_session') as mock_assumed:
    mock_assumed.return_value = make_mock_session()
    try:
        session = verify_connection(
            mock_connection_no_region.role_arn,
            mock_connection_no_region.account_id,
            mock_connection_no_region.external_id,
            mock_connection_no_region.region  # This is None!
        )
        print(f"   verify_connection with None region succeeded")
    except Exception as e:
        print(f"   verify_connection failed: {type(e).__name__}: {e}")
        tb.print_exc()

print("\n" + "=" * 60)
print("TEST COMPLETE")
print("=" * 60)