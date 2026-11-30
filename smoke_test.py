import io
import csv
import time
import uuid
import requests

BASE_URL = "http://localhost:5000"
API_URL = f"{BASE_URL}/api"

NSL_KDD_COLUMNS = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
]


def build_synthetic_csv():
    """Generates a 6-row NSL-KDD CSV (3 benign flows + 3 Neptune SYN flood attacks)."""
    normal_row = {
        'duration': 0, 'protocol_type': 'tcp', 'service': 'http', 'flag': 'SF',
        'src_bytes': 312, 'dst_bytes': 4820, 'land': 0, 'wrong_fragment': 0,
        'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 1,
        'num_compromised': 0, 'root_shell': 0, 'su_attempted': 0, 'num_root': 0,
        'num_file_creations': 0, 'num_shells': 0, 'num_access_files': 0,
        'num_outbound_cmds': 0, 'is_host_login': 0, 'is_guest_login': 0,
        'count': 5, 'srv_count': 5, 'serror_rate': 0.0, 'srv_serror_rate': 0.0,
        'rerror_rate': 0.0, 'srv_rerror_rate': 0.0, 'same_srv_rate': 1.0,
        'diff_srv_rate': 0.0, 'srv_diff_host_rate': 0.0, 'dst_host_count': 30,
        'dst_host_srv_count': 30, 'dst_host_same_srv_rate': 1.0,
        'dst_host_diff_srv_rate': 0.0, 'dst_host_same_src_port_rate': 0.03,
        'dst_host_srv_diff_host_rate': 0.0, 'dst_host_serror_rate': 0.0,
        'dst_host_srv_serror_rate': 0.0, 'dst_host_rerror_rate': 0.0,
        'dst_host_srv_rerror_rate': 0.0
    }

    syn_flood_row = {
        'duration': 0, 'protocol_type': 'tcp', 'service': 'private', 'flag': 'S0',
        'src_bytes': 0, 'dst_bytes': 0, 'land': 0, 'wrong_fragment': 0,
        'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 0,
        'num_compromised': 0, 'root_shell': 0, 'su_attempted': 0, 'num_root': 0,
        'num_file_creations': 0, 'num_shells': 0, 'num_access_files': 0,
        'num_outbound_cmds': 0, 'is_host_login': 0, 'is_guest_login': 0,
        'count': 245, 'srv_count': 18, 'serror_rate': 1.0, 'srv_serror_rate': 1.0,
        'rerror_rate': 0.0, 'srv_rerror_rate': 0.0, 'same_srv_rate': 0.07,
        'diff_srv_rate': 0.06, 'srv_diff_host_rate': 0.0, 'dst_host_count': 255,
        'dst_host_srv_count': 18, 'dst_host_same_srv_rate': 0.07,
        'dst_host_diff_srv_rate': 0.06, 'dst_host_same_src_port_rate': 0.0,
        'dst_host_srv_diff_host_rate': 0.0, 'dst_host_serror_rate': 1.0,
        'dst_host_srv_serror_rate': 1.0, 'dst_host_rerror_rate': 0.0,
        'dst_host_srv_rerror_rate': 0.0
    }

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=NSL_KDD_COLUMNS)
    writer.writeheader()
    for _ in range(3):
        writer.writerow(normal_row)
    for _ in range(3):
        writer.writerow(syn_flood_row)

    buf.seek(0)
    return buf.getvalue().encode("utf-8"), syn_flood_row


def log_step(label, passed, detail=""):
    badge = "[PASS]" if passed else "[FAIL]"
    print(f"{badge} {label:<38} {detail}")
    if not passed:
        raise AssertionError(f"Smoke test failed at: {label} -> {detail}")


def run_smoke_test():
    print("\n=== SentinelIDS End-to-End Smoke Test ===\n")
    test_id = uuid.uuid4().hex[:6]
    email = f"analyst_{test_id}@sentinel.local"
    password = "TestPassword@123"

    # 1. Authentication (Register + Login)
    reg_res = requests.post(f"{API_URL}/auth/register", json={
        "username": f"analyst_{test_id}",
        "email": email,
        "password": password
    }, timeout=10)
    log_step("1. Analyst Registration", reg_res.status_code in (200, 201), f"HTTP {reg_res.status_code}")

    login_res = requests.post(f"{API_URL}/auth/login", json={
        "email": email,
        "password": password
    }, timeout=10)
    token = login_res.json().get("access_token") or login_res.json().get("token")
    log_step("2. JWT Login & Token Issue", login_res.status_code == 200 and bool(token), "Bearer token acquired")
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Batch CSV Inference (/api/predict)
    csv_bytes, sample_attack = build_synthetic_csv()
    files = {"file": ("smoke_nsl_kdd.csv", csv_bytes, "text/csv")}
    pred_res = requests.post(f"{API_URL}/predict", headers=headers, files=files, timeout=20)
    pred_data = pred_res.json() if pred_res.ok else {}
    total_rows = pred_data.get("summary", {}).get("total", len(pred_data.get("predictions", pred_data.get("results", []))))
    log_step("3. Random Forest Batch /predict", pred_res.status_code == 200 and total_rows == 6, f"Classified {total_rows} rows")

    # 3. SQLite History Persistence (/api/history)
    hist_res = requests.get(f"{API_URL}/history", headers=headers, timeout=10)
    hist_json = hist_res.json() if hist_res.ok else []
    runs = hist_json.get("runs", hist_json) if isinstance(hist_json, dict) else hist_json
    log_step("4. SQLite Forensic /history", hist_res.status_code == 200 and len(runs) >= 1, f"{len(runs)} archived scan(s)")

    # 4. Global & Local Explainable AI (/api/model/insights & /explain-row)
    glob_res = requests.get(f"{API_URL}/model/insights", headers=headers, timeout=10)
    glob_ok = glob_res.status_code == 200 and len(glob_res.json().get("feature_importances", [])) > 0
    log_step("5. Global XAI /model/insights", glob_ok, f"HTTP {glob_res.status_code}")

    loc_res = requests.post(
        f"{API_URL}/model/explain-row",
        headers=headers,
        json={"packet": {**sample_attack, "prediction": "Attack"}},
        timeout=10
    )
    drivers = loc_res.json().get("drivers", []) if loc_res.ok else []
    log_step("6. Local SHAP /model/explain-row", loc_res.status_code == 200 and len(drivers) == 3, f"Top driver: {drivers[0]['feature'] if drivers else 'none'}")

    # 5. SOAR Overview, Manual Rule Dispatch & Rollback
    soar_res = requests.get(f"{API_URL}/soar/overview", headers=headers, timeout=10)
    log_step("7. SOAR Engine /soar/overview", soar_res.status_code == 200, f"HTTP {soar_res.status_code}")

    mit_res = requests.post(f"{API_URL}/soar/mitigate", headers=headers, json={
        "protocol_type": "tcp",
        "service": "http",
        "flag": "S0",
        "prediction": "SmokeTest_SYN",
        "confidence": 99.9,
        "action_type": "DROP_FLOW"
    }, timeout=10)
    log_step("8. SOAR Manual Rule Enforcement", mit_res.status_code in (200, 201), f"HTTP {mit_res.status_code}")

    # Clean up test rule via revoke
    updated_actions = requests.get(f"{API_URL}/soar/overview", headers=headers, timeout=10).json().get("actions", [])
    if updated_actions:
        latest_id = updated_actions[0]["id"]
        rev_res = requests.patch(f"{API_URL}/soar/actions/{latest_id}/revoke", headers=headers, timeout=10)
        log_step("9. SOAR Firewall Rule Rollback", rev_res.status_code == 200, f"Revoked rule #{latest_id}")

    # 6. RAG Security Copilot (/api/copilot/chat)
    cop_res = requests.post(f"{API_URL}/copilot/chat", headers=headers, json={
        "message": "Summarize the latest scan threats."
    }, timeout=25)
    reply_text = cop_res.json().get("reply", "") if cop_res.ok else ""
    log_step("10. Gemini RAG /copilot/chat", cop_res.status_code == 200 and len(reply_text) > 15, f"Reply length: {len(reply_text)} chars")

    # 7. Real-Time Socket.IO Packet Stream
    try:
        import socketio
        sio = socketio.Client()
        received_packets = []

        @sio.on("packet_update")
        def on_packet(data):
            received_packets.append(data)

        sio.connect(BASE_URL, transports=["websocket", "polling"], wait_timeout=5)
        sio.emit("start_stream", {"user_id": 1})
        time.sleep(2.5)
        sio.emit("stop_stream")
        sio.disconnect()

        log_step("11. Socket.IO Live Packet Stream", len(received_packets) > 0, f"Received {len(received_packets)} live frame(s)")
    except ImportError:
        print("[SKIP] 11. Socket.IO Live Packet Stream       Install 'python-socketio[client]' to test WS via CLI")

    print("\nAll SentinelIDS smoke checks passed.\n")


if __name__ == "__main__":
    run_smoke_test()
