"""
Automated test to diagnose scan error with region parameter
"""

import requests
import json
import time
from datetime import datetime, timezone

# Test configuration
API_URL = "http://127.0.0.1:5000/api"
FRONTEND_URL = "http://localhost:5177"

def test_scan_error():
    print("=" * 60)
    print("TESTING SCAN ERROR DIAGNOSIS")
    print("=" * 60)
    
    # Step 1: Login
    print("\n1. Logging in...")
    login_response = requests.post(f"{API_URL}/auth/login", json={
        "email": "test+55921@cloudguard.local",
        "password": "testpassword123456"
    })
    
    if login_response.status_code != 200:
        print(f"   Login failed: {login_response.status_code}")
        print(f"   Response: {login_response.text}")
        return
    
    token = login_response.json()["data"]["token"]
    print(f"   Login successful, token: {token[:50]}...")
    
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    
    # Step 2: Get AWS connections
    print("\n2. Getting AWS connections...")
    connections_response = requests.get(f"{API_URL}/aws-connections", headers=headers)
    
    if connections_response.status_code != 200:
        print(f"   Failed to get connections: {connections_response.status_code}")
        print(f"   Response: {connections_response.text}")
        return
    
    connections = connections_response.json()["data"]
    print(f"   Found {len(connections)} connections")
    
    if not connections:
        print("   No AWS connections found. Please create one first.")
        return
    
    # Display connection details
    for conn in connections:
        print(f"\n   Connection ID: {conn['id']}")
        print(f"   Account ID: {conn['account_id']}")
        print(f"   Region: {conn['region']}")
        print(f"   Status: {conn['status']}")
        print(f"   Role ARN: {conn['role_arn']}")
        print(f"   Last Error: {conn.get('last_error', 'None')}")
    
    # Use the first connected connection
    connected_connection = None
    for conn in connections:
        if conn['status'] == 'CONNECTED':
            connected_connection = conn
            break
    
    if not connected_connection:
        print("\n   No connected connection found. Using first connection anyway.")
        connected_connection = connections[0]
    
    print(f"\n   Using connection: {connected_connection['id']}")
    print(f"   Account: {connected_connection['account_id']}")
    print(f"   Region: {connected_connection['region']}")
    
    # Step 3: Start a scan
    print(f"\n3. Starting scan for connection {connected_connection['id']}...")
    scan_response = requests.post(f"{API_URL}/scans", 
                                  headers=headers, 
                                  json={"connection_id": connected_connection['id']})
    
    print(f"   Scan response status: {scan_response.status_code}")
    print(f"   Scan response: {scan_response.text}")
    
    if scan_response.status_code != 202:
        print("   Failed to start scan")
        return
    
    scan_data = scan_response.json()["data"]
    scan_id = scan_data["id"]
    print(f"   Scan started with ID: {scan_id}")
    
    # Step 4: Monitor scan progress
    print(f"\n4. Monitoring scan progress...")
    max_wait = 30  # seconds
    start_time = time.time()
    
    while time.time() - start_time < max_wait:
        time.sleep(2)
        
        # Get scan status
        scan_detail_response = requests.get(f"{API_URL}/scans/{scan_id}", headers=headers)
        
        if scan_detail_response.status_code != 200:
            print(f"   Failed to get scan details: {scan_detail_response.status_code}")
            break
        
        scan_detail = scan_detail_response.json()["data"]
        status = scan_detail["status"]
        progress = scan_detail["progress"]
        stage = scan_detail["stage"]
        error = scan_detail.get("error")
        error_detail = scan_detail.get("error_detail")
        
        print(f"   Status: {status}, Progress: {progress}%, Stage: {stage}")
        
        if error:
            print(f"   ERROR: {error}")
            if error_detail:
                print(f"   ERROR DETAIL: {error_detail}")
            
            # Get coverage details
            coverage_response = requests.get(f"{API_URL}/scans/{scan_id}/coverage", headers=headers)
            if coverage_response.status_code == 200:
                coverage = coverage_response.json()["data"]
                print(f"   Coverage items: {len(coverage)}")
                for cov in coverage[:5]:  # Show first 5
                    print(f"      - {cov['service']} in {cov['region']}: {cov['status']}")
                    if cov.get('error_message'):
                        print(f"        Error: {cov['error_message']}")
            break
        
        if status in ["COMPLETED", "FAILED"]:
            break
    
    # Step 5: Check logs
    print(f"\n5. Checking backend logs...")
    try:
        with open("C:/Users/athar/OneDrive/Documents/CloudGuard/logs/cloudguard.log", "r") as f:
            lines = f.readlines()
            # Get last 50 lines that contain scan info
            scan_logs = [line for line in lines[-100:] if "scan" in line.lower() or "region" in line.lower()]
            print("   Recent scan-related logs:")
            for line in scan_logs[-10:]:
                print(f"   {line.strip()}")
    except Exception as e:
        print(f"   Could not read logs: {e}")
    
    print("\n" + "=" * 60)
    print("TEST COMPLETED")
    print("=" * 60)

if __name__ == "__main__":
    test_scan_error()
