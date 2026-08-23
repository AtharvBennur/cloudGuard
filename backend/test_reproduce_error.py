"""
Reproduce the exact KeyError: 'region' by stepping through the scan flow
"""
import sys
sys.path.insert(0, 'C:/Users/athar/OneDrive/Documents/CloudGuard/backend')

from unittest.mock import MagicMock, patch, PropertyMock
from types import SimpleNamespace

print("=" * 60)
print("REPRODUCING KeyError: 'region'")
print("=" * 60)

# Step 1: Test the execute_scan flow
print("\n1. Testing run_scan with mock AWS...")
from app.services.scanner import run_scan, verify_connection, assumed_session
from app.services.aws.base import normalize_region

# Mock scan object
mock_scan = SimpleNamespace(
    id="test-scan-123",
    organization_id="org-123"
)

# Mock connection object with region
mock_connection = SimpleNamespace(
    role_arn="arn:aws:iam::482314592899:role/CloudGuardSecurityRole",
    account_id="482314592899",
    external_id="test-external-id",
    region="us-east-1"  # Valid region
)

def mock_verify_connection(*args, **kwargs):
    """Mock verify_connection - just return a mock session"""
    print(f"   verify_connection called with region={args[3] if len(args) > 3 else kwargs.get('region')}")
    mock_session = MagicMock()
    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": "482314592899",
        "Arn": f"arn:aws:sts::482314592899:assumed-role/CloudGuardSecurityRole/test"
    }
    mock_session.client.return_value = mock_sts
    return mock_session

def mock_discover_resources(*args, **kwargs):
    print(f"   discover_resources called with region={args[1] if len(args) > 1 else kwargs.get('region')}")
    return []

# Test 1: Direct call to run_scan
print("\n2. Calling run_scan directly...")
with patch('app.services.scanner.verify_connection', side_effect=mock_verify_connection):
    with patch('app.services.scanner.SCANNER_REGISTRY', {
        'S3': type('S3Scanner', (), {
            'service_name': 'S3',
            'discover_resources': lambda self, session, region: [],
            'scan_resource': lambda self, session, resource, scan, connection: []
        })
    }):
        try:
            results = run_scan(mock_scan, mock_connection, "test-external-id", lambda p, s: print(f"   Progress: {p}%, Stage: {s}"))
            print(f"   run_scan succeeded, found {len(results)} results")
        except KeyError as e:
            print(f"   KeyError caught: {e}")
            import traceback
            traceback.print_exc()
        except Exception as e:
            print(f"   Other exception: {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()

print("\n" + "=" * 60)
print("TEST COMPLETE")
print("=" * 60)