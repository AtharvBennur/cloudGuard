"""
Test that executes the full scan flow with mocked AWS to trace the exact KeyError
"""
import sys
sys.path.insert(0, 'C:/Users/athar/OneDrive/Documents/CloudGuard/backend')

from unittest.mock import MagicMock, patch
from types import SimpleNamespace
import traceback as tb

print("=" * 60)
print("TESTING FULL EXECUTE_SCAN FLOW WITH MOCKED AWS")
print("=" * 60)

# Create mock objects
mock_scan = SimpleNamespace(
    id="test-scan-123",
    organization_id="org-123"
)

mock_connection = SimpleNamespace(
    id="conn-123",
    role_arn="arn:aws:iam::482314592899:role/CloudGuardSecurityRole",
    account_id="482314592899",
    external_id="test-external-id",
    region="us-east-1"
)

# Mock the verify_connection to return a mock session
def mock_verify_connection(*args, **kwargs):
    print(f"   verify_connection called: role_arn={args[0][:50]}..., account={args[1]}, region={args[3]}")
    mock_session = MagicMock()
    
    # Mock STS get_caller_identity
    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": "482314592899",
        "Arn": "arn:aws:sts::482314592899:assumed-role/CloudGuardSecurityRole/test"
    }
    
    # Mock EC2 describe_regions
    mock_ec2 = MagicMock()
    mock_ec2.describe_regions.return_value = {
        "Regions": [{"RegionName": "us-east-1"}, {"RegionName": "us-west-2"}]
    }
    
    def get_client(service, region_name=None):
        if service == "sts":
            return mock_sts
        elif service == "ec2":
            return mock_ec2
        return MagicMock()
    
    mock_session.client.side_effect = get_client
    return mock_session

# Mock discover_regions
def mock_discover_regions(session, fallback_region):
    print(f"   discover_regions called: fallback_region={fallback_region}")
    return ["us-east-1", "us-west-2"]

# Test calling run_scan directly
print("\n1. Testing run_scan with mocked session...")

from app.services.scanner import run_scan, SCANNER_REGISTRY

# Mock each scanner to return empty results
for name, scanner_cls in SCANNER_REGISTRY.items():
    scanner_cls.discover_resources = lambda self, session, region: []
    scanner_cls.scan_resource = lambda self, session, resource, scan, connection: []

# Now test
with patch('app.services.scanner.verify_connection', side_effect=mock_verify_connection):
    try:
        results = run_scan(
            mock_scan,
            mock_connection,
            "test-external-id",
            lambda p, s: print(f"   Progress: {p}%, Stage: {s}")
        )
        print(f"   SUCCESS: run_scan returned {len(results)} results")
    except KeyError as e:
        print(f"   KeyError: {e}")
        tb.print_exc()
    except Exception as e:
        print(f"   Exception: {type(e).__name__}: {e}")
        tb.print_exc()

# Restore original methods
from app.services.aws.scanners import core
import importlib
importlib.reload(core)

print("\n" + "=" * 60)
print("TEST COMPLETE")
print("=" * 60)