"""
Test to reproduce the ScanCoverage commit issue
"""
import sys
sys.path.insert(0, 'C:/Users/athar/OneDrive/Documents/CloudGuard/backend')

import os
os.environ['DATABASE_URL'] = 'sqlite:///C:/Users/athar/OneDrive/Documents/CloudGuard/backend/instance/cloudguard.db'

from app import create_app
from app.extensions import db
from app.models import Scan, ScanCoverage, AWSConnection
from app.services.aws.service_discovery import discover_regions

app = create_app()

with app.app_context():
    # Get a connection
    conn = db.session.get(AWSConnection, 'c499daf6-898f-462f-b294-99ff305a36af')
    print(f"Connection: {conn.account_id}, region={conn.region}")
    
    # Create scan
    scan = Scan(
        id='test-scan-debug',
        organization_id=conn.organization_id,
        connection_id=conn.id,
        status='RUNNING'
    )
    db.session.add(scan)
    db.session.commit()
    print(f"Created scan: {scan.id}")
    
    # Try to get regions (mock)
    class MockSession:
        def client(self, name, region_name=None):
            class MockEC2:
                def describe_regions(self, **kwargs):
                    return {'Regions': [{'RegionName': 'us-east-1'}]}
            return MockEC2()
    
    mock_session = MockSession()
    regions = discover_regions(mock_session, 'us-east-1')
    print(f"Regions: {regions}")
    
    # Try to create ScanCoverage records
    try:
        coverage = [
            ScanCoverage(
                scan_id=scan.id,
                account_id=conn.account_id,
                region=r,
                service='S3',
                status='SCANNING'
            )
            for r in regions
        ]
        db.session.add_all(coverage)
        db.session.commit()
        print(f"SUCCESS: Created {len(coverage)} ScanCoverage records")
    except Exception as e:
        print(f"ERROR creating ScanCoverage: {type(e).__name__}: {e}")
        import traceback
        traceback.print_exc()
    
    # Cleanup
    db.session.delete(scan)
    db.session.commit()
    print("Cleanup done")