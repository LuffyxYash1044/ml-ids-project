import importlib.util
import os
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

_root_app_path = os.path.join(ROOT_DIR, 'app.py')
_spec = importlib.util.spec_from_file_location('sentinel_root_app', _root_app_path)
_root_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_root_module)

app = _root_module.app
socketio = _root_module.socketio

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"[INFO] Starting Flask-SocketIO server from backend/app.py on http://0.0.0.0:{port}")
    socketio.run(app, debug=False, host="0.0.0.0", port=port)
