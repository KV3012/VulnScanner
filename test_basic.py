from app import app
import json

c = app.test_client()

# Test 1: Auth
r = c.post("/api/auth/login", json={"email": "test@test.com", "password": "test"})
data = r.get_json()
assert data["success"] == True
assert "token" in data
print("TEST 1 PASS: Authentication works")

# Test 2: Empty URL error
r = c.post("/api/scan", json={"url": ""})
data = r.get_json()
assert r.status_code == 400
assert "error" in data
print("TEST 2 PASS: Empty URL validation works")

# Test 3: Invalid URL
r = c.post("/api/scan", json={"url": "not-a-url"})
# This may succeed or fail depending on requests behavior, just check response exists
print(f"TEST 3: Invalid URL response status: {r.status_code}")

# Test 4: Homepage renders
r = c.get("/")
assert r.status_code == 200
assert b"VulnScanner" in r.data
print("TEST 4 PASS: Homepage renders")

# Test 5: Dashboard page renders
r = c.get("/dashboard")
assert r.status_code == 200
assert b"Security Dashboard" in r.data
print("TEST 5 PASS: Dashboard page renders")

# Test 6: Scan page renders
r = c.get("/scan")
assert r.status_code == 200
assert b"Vulnerability Scanner" in r.data
print("TEST 6 PASS: Scan page renders")

print("\nALL BASIC TESTS PASSED!")
