import uuid
import requests

BASE_URL = "http://localhost:5000/api"

test_id = uuid.uuid4().hex[:6]
username = f"analyst_{test_id}"
email = f"analyst_{test_id}@sentinel.local"
original_password = "Password123!"
new_password = "UpdatedPassword456!"

print("\n=== Testing Analyst Profile Endpoints ===")

# 1. Register & Login
reg_res = requests.post(f"{BASE_URL}/auth/register", json={
    "username": username,
    "email": email,
    "password": original_password
}, timeout=10)
assert reg_res.status_code == 201, f"Registration failed: {reg_res.text}"

login_res = requests.post(f"{BASE_URL}/auth/login", json={
    "email": email,
    "password": original_password
}, timeout=10)
assert login_res.status_code == 200, f"Login failed: {login_res.text}"
token = login_res.json().get("access_token") or login_res.json().get("token")
headers = {"Authorization": f"Bearer {token}"}
print("[PASS] 1. Registered and logged in successfully")

# 2. Test GET /api/profile
profile_res = requests.get(f"{BASE_URL}/profile", headers=headers, timeout=10)
print("Profile Response Status:", profile_res.status_code)
print("Profile Response JSON:", profile_res.json())
assert profile_res.status_code == 200, f"GET /api/profile failed: {profile_res.text}"
data = profile_res.json()
assert "analyst" in data, "Missing 'analyst' in response"
assert "metrics" in data, "Missing 'metrics' in response"
assert data["analyst"]["username"] == username, f"Expected username {username}, got {data['analyst']['username']}"
assert data["analyst"]["email"] == email, f"Expected email {email}, got {data['analyst']['email']}"
assert "total_runs" in data["metrics"], "Missing 'total_runs'"
assert "active_rules" in data["metrics"], "Missing 'active_rules'"
print("[PASS] 2. GET /api/profile verified")

# 3. Test PATCH /api/profile/password validation (<8 chars)
short_res = requests.patch(f"{BASE_URL}/profile/password", headers=headers, json={
    "current_password": original_password,
    "new_password": "short"
}, timeout=10)
assert short_res.status_code == 400, f"Expected 400 for short password, got {short_res.status_code}"
print("[PASS] 3. Short password validation (< 8 chars) returned 400")

# 4. Test PATCH /api/profile/password with wrong current password
wrong_res = requests.patch(f"{BASE_URL}/profile/password", headers=headers, json={
    "current_password": "WrongPassword123!",
    "new_password": new_password
}, timeout=10)
assert wrong_res.status_code == 401, f"Expected 401 for wrong current password, got {wrong_res.status_code}"
print("[PASS] 4. Incorrect current password rejected with 401")

# 5. Test PATCH /api/profile/password with valid credentials
success_res = requests.patch(f"{BASE_URL}/profile/password", headers=headers, json={
    "current_password": original_password,
    "new_password": new_password
}, timeout=10)
assert success_res.status_code == 200, f"Password update failed: {success_res.text}"
print("[PASS] 5. Password successfully updated")

# 6. Verify login with new password
login_new = requests.post(f"{BASE_URL}/auth/login", json={
    "email": email,
    "password": new_password
}, timeout=10)
assert login_new.status_code == 200, f"Login with new password failed: {login_new.text}"
print("[PASS] 6. Login with updated password confirmed")

# 7. Test PATCH /api/profile/avatar invalid bot rejection
invalid_avatar_res = requests.patch(f"{BASE_URL}/profile/avatar", headers=headers, json={
    "avatar": "robot_dog"
}, timeout=10)
assert invalid_avatar_res.status_code == 400, f"Expected 400 for invalid bot, got {invalid_avatar_res.status_code}"
print("[PASS] 7. Invalid avatar selection rejected with 400")

# 8. Test PATCH /api/profile/avatar with valid bot selection
valid_avatar_res = requests.patch(f"{BASE_URL}/profile/avatar", headers=headers, json={
    "avatar": "flower"
}, timeout=10)
assert valid_avatar_res.status_code == 200, f"Valid avatar update failed: {valid_avatar_res.text}"
assert valid_avatar_res.json().get("avatar") == "flower"
print("[PASS] 8. Avatar successfully updated to 'flower'")

# 9. Test GET /api/profile reflects updated avatar
profile_after = requests.get(f"{BASE_URL}/profile", headers=headers, timeout=10)
assert profile_after.status_code == 200
assert profile_after.json()["avatar"] == "flower", f"Expected root avatar 'flower', got {profile_after.json().get('avatar')}"
assert profile_after.json()["analyst"].get("avatar") == "flower", f"Expected analyst avatar 'flower', got {profile_after.json()['analyst'].get('avatar')}"
print("[PASS] 9. GET /api/profile confirms persisted avatar 'flower' at root and inside analyst object")

print("\n>>> ALL PROFILE ENDPOINT CHECKS (INCLUDING AVATAR) PASSED SUCCESSFULLY! <<<\n")
