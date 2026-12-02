import os
import sys

# Ensure root ml-ids-project directory is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app, socketio

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"[INFO] Starting Flask-SocketIO server from backend/app.py on http://0.0.0.0:{port}")
    socketio.run(app, debug=False, host="0.0.0.0", port=port)
