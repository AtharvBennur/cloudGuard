"""
Test scan via API to capture actual region error
"""
import requests
import time

API_URL = "http://127.0.0.1:5000/api"

print("=" * 60)
print("Testing scan via API to capture region error")
print("=" * 60)

# Try to login
print("\n1. Trying login...")
login_resp = requests.post(f"{API_URL}/auth/login", json={
    "email": "test+55921@cloudguard.local",
    "password": "testpassword123456"
}, timeout=10)

if login_resp.status_code != 200:
    print(f"   Login failed: {login_resp.status_code}")
    print(f"   Response: {login_resp.text}")
    
    # Try to register
    print("\n2. Trying registration...")
    register_resp = requests.post(f"{API_URL}/auth/register", json={
        "email": "test+55921@cloudguard.local",
        "password": "testpassword123456",
        "organization_name": "Test Org"
    }, timeout=10)
    print(f"   Register response: {register_resp.status_code}")
    if register_resp.status_code in [200, 201]:
        token = register_resp.json()["data"]["token"]
        print(f"   Got token: {token[:50]}...")
    else:
        print(f"   Response: {register_resp.text}")
        print("\n   Could not authenticate. Running manual mock test instead...")
else:
    token = login_resp.json()["data"]["token"]
    print(f"   Got token: {token[:50]}...")
    
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    
    # Get connections
    print("\n3. Getting AWS connections...")
    conns_resp = requests.get(f"{API_URL}/aws-connections", headers=headers, timeout=10)
    print(f"   Response: {conns_resp.status_code}")
    
    if conns_resp.status_code == 200:
        connections = conns_resp.json().get("data", [])
        print(f"   Found {len(connections)} connections")
        
        for conn in connections:
            print(f"   - {conn['id']}: {conn['account_id']} ({conn['region']}) status={conn['status']}")
            
        # Try to start a scan
        if connections:
            conn = connections[0]
            print(f"\n4. Starting scan on connection {conn['id']}...")
            scan_resp = requests.post(f"{API_URL}/scans", 
                                      headers=headers, 
                                      json={"connection_id": conn['id']}, 
                                      timeout=10)
            print(f"   Response: {scan_resp.status_code}")
            print(f"   Body: {scan_resp.text}")
            
            if scan_resp.status_code == 202:
                scan_data = scan_resp.json()["data"]
                scan_id = scan_data["id"]
                print(f"   Scan started: {scan_id}")
                
                # Wait and check status
                print("\n5. Checking scan status...")
                for i in range(10):
                    time.sleep(2)
                    status_resp = requests.get(f"{API_URL}/scans/{scan_id}", headers=headers, timeout=10)
                    if status_resp.status_code == 200:
                        status_data = status_resp.json()["data"]
                        print(f"   [{i+1}] Status: {status_data['status']}, Progress: {status_data['progress']}%, Error: {status_data.get('error')}")
                        if status_data['status'] in ['COMPLETED', 'FAILED']:
                            break

print("\n" + "=" * 60)
print("Done")
print("=" * 60)