from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="analyst")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    avatar = db.Column(db.String(50), default="droid")

class PredictionRun(db.Model):
    __tablename__ = 'prediction_runs'
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    total_records = db.Column(db.Integer, nullable=False)
    normal_count = db.Column(db.Integer, nullable=False)
    attack_count = db.Column(db.Integer, nullable=False)

class ThreatLog(db.Model):
    __tablename__ = 'threat_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    run_id = db.Column(db.Integer, db.ForeignKey('prediction_runs.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    row_index = db.Column(db.Integer, nullable=False)
    protocol_type = db.Column(db.String(20))
    service = db.Column(db.String(50))
    flag = db.Column(db.String(20))
    src_bytes = db.Column(db.Float, default=0.0)
    dst_bytes = db.Column(db.Float, default=0.0)
    prediction = db.Column(db.String(50), nullable=False)
    confidence = db.Column(db.Float, nullable=False)

class SoarPolicy(db.Model):
    __tablename__ = 'soar_policies'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    target_category = db.Column(db.String(50), nullable=False)  # e.g., 'ALL_ATTACKS', 'DoS', 'Probe', 'U2R', 'R2L'
    min_confidence = db.Column(db.Float, default=95.0)
    action_type = db.Column(db.String(50), nullable=False)      # e.g., 'DROP_FLOW', 'SYN_RATE_LIMIT', 'QUARANTINE_PORT'
    is_enabled = db.Column(db.Boolean, default=True)

class IncidentAction(db.Model):
    __tablename__ = 'incident_actions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    threat_log_id = db.Column(db.Integer, db.ForeignKey('threat_logs.id'), nullable=True)
    attack_label = db.Column(db.String(50), nullable=False)
    protocol_type = db.Column(db.String(20), default='tcp')
    service = db.Column(db.String(50), default='http')
    flag = db.Column(db.String(20), default='SF')
    confidence = db.Column(db.Float, nullable=False)
    action_type = db.Column(db.String(50), nullable=False)
    firewall_rule = db.Column(db.String(255), nullable=False)
    trigger_mode = db.Column(db.String(20), default='AUTO_PLAYBOOK')  # 'AUTO_PLAYBOOK' or 'MANUAL_ANALYST'
    status = db.Column(db.String(20), default='ACTIVE')               # 'ACTIVE' or 'REVOKED'
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
