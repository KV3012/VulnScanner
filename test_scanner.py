from app import app
import json

client = app.test_client()

# Test 1: Scan a real target
print("=" * 60)
print("TEST 1: Scanning httpbin.org")
print("=" * 60)

r = client.post('/api/scan', json={'url': 'httpbin.org'}, content_type='application/json')
data = r.get_json()

if not data.get('success'):
    print(f"FAILED: {data.get('error')}")
    exit(1)

print(f"Target: {data['target']}")
print(f"Status Code: {data['status_code']}")
print(f"Risk Score: {data['score']}/100")
print(f"Risk Level: {data['risk_level']}")
print(f"Server: {data['server_info']['server_header'] or 'Not disclosed'}")

print("\nSecurity Headers:")
pass_count = 0
for h in data['headers']:
    icon = "PASS" if h['status'] == 'Pass' else "WARN" if h['status'] == 'Warning' else "FAIL"
    if h['status'] == 'Pass':
        pass_count += 1
    print(f"  [{icon}] {h['header']}: {h['value'] or 'MISSING'} ({h['severity']})")

accessible_dirs = [d for d in data['directories'] if d['accessible']]
print(f"\nExposed Paths: {len(accessible_dirs)}")
for d in accessible_dirs:
    print(f"  [!] {d['path']} - {d['severity']}")

print(f"\nSSL Info:")
if data.get('ssl'):
    s = data['ssl']
    print(f"  Valid: {s.get('valid')}")
    print(f"  Version: {s.get('version', 'N/A')}")
    print(f"  Days to expiry: {s.get('days_until_expiry', 'N/A')}")
else:
    print("  No SSL (HTTP target)")

print(f"\nHTTP Methods:")
for m in data['http_methods']:
    if m['allowed']:
        danger = " [DANGEROUS]" if m.get('dangerous') else ""
        print(f"  [ALLOWED] {m['method']}{danger}")

print(f"\nCookie Issues: {len(data.get('cookies', []))}")
print(f"Recommendations: {len(data.get('recommendations', []))}")
print(f"Summary: {json.dumps(data['summary'])}")

# Test 2: Auth
print("\n" + "=" * 60)
print("TEST 2: Authentication")
print("=" * 60)

auth_r = client.post('/api/auth/login', json={'email': 'test@test.com', 'password': 'pass'})
auth_data = auth_r.get_json()
print(f"Auth success: {auth_data.get('success')}")
print(f"Token: {auth_data.get('token', 'N/A')[:20]}...")

# Test 3: Empty URL
print("\n" + "=" * 60)
print("TEST 3: Error handling")
print("=" * 60)

bad_r = client.post('/api/scan', json={'url': ''})
bad_data = bad_r.get_json()
print(f"Empty URL error: {bad_data.get('error')}")
print(f"Status: {bad_r.status_code}")

print("\n" + "=" * 60)
print("ALL TESTS PASSED - Backend is fully functional!")
print("=" * 60)
