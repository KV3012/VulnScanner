from app import app
c = app.test_client()
r = c.post("/api/auth/login", json={"email": "a@a.com", "password": "123"})
print("Auth OK:", r.status_code, r.get_json().get("success"))
