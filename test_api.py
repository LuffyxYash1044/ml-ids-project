import uuid
import pytest
from app import app, db

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client

def test_user_registration(client):
    """Test that a new user can successfully register."""
    unique_email = f"test_{uuid.uuid4().hex[:8]}@company.com"
    response = client.post('/api/auth/register', json={
        'email': unique_email,
        'password': 'securepassword123'
    })
    
    assert response.status_code == 201
    assert b'User registered successfully' in response.data

def test_duplicate_registration_fails(client):
    """Test that the API rejects duplicate email addresses."""
    unique_email = f"test_{uuid.uuid4().hex[:8]}@company.com"
    # Register the first time
    client.post('/api/auth/register', json={
        'email': unique_email,
        'password': 'securepassword123'
    })
    
    # Attempt to register again with the same email
    response = client.post('/api/auth/register', json={
        'email': unique_email,
        'password': 'newpassword456'
    })
    
    assert response.status_code == 400
    assert b'User already exists' in response.data

def test_rag_endpoint_neptune(client):
    """Test that the RAG endpoint returns structured intelligence and remediation for Neptune attack."""
    response = client.post('/api/rag', json={
        'attack_type': 'Neptune',
        'query': 'How to mitigate TCP SYN flood?',
        'packet_data': {'protocol_type': 'tcp', 'flag': 'S0', 'serror_rate': 1.0}
    })
    assert response.status_code == 200
    data = response.get_json()
    assert data['status'] == 'success'
    assert 'Neptune' in data['attack_type']
    assert data['severity'] == 'CRITICAL'
    assert 'T1498' in data['mitre_attack']
    assert len(data['remediation_steps']) > 0
    assert 'analysis' in data
    assert 'retrieved_intel' in data

def test_rag_endpoint_alias_analyze_threat(client):
    """Test that the alias endpoint /api/analyze-threat works identically."""
    response = client.post('/api/analyze-threat', json={
        'attack_type': 'Smurf',
        'query': 'Explain ICMP broadcast attack'
    })
    assert response.status_code == 200
    data = response.get_json()
    assert data['status'] == 'success'
    assert 'Smurf' in data['attack_type']
    assert 'T1498' in data['mitre_attack']
    assert any('icmp' in step.lower() for step in data['remediation_steps'])

def test_copilot_chat_requires_auth(client):
    """Test that /api/copilot/chat requires a valid JWT token."""
    response = client.post('/api/copilot/chat', json={'message': 'What is DoS?'})
    assert response.status_code == 401

def test_copilot_chat_empty_message(client):
    """Test that /api/copilot/chat rejects empty messages."""
    unique_email = f"test_{uuid.uuid4().hex[:8]}@company.com"
    client.post('/api/auth/register', json={'email': unique_email, 'password': 'password123'})
    login_res = client.post('/api/auth/login', json={'email': unique_email, 'password': 'password123'})
    token = login_res.get_json()['token']
    
    response = client.post('/api/copilot/chat', 
                           headers={'Authorization': f'Bearer {token}'},
                           json={'message': ''})
    assert response.status_code == 400
    assert b'Message cannot be empty' in response.data

def test_threat_log_model(client):
    """Test that ThreatLog records can be persisted and queried."""
    from database import User, PredictionRun, ThreatLog
    with app.app_context():
        unique_email = f"test_{uuid.uuid4().hex[:8]}@company.com"
        user = User(email=unique_email, password_hash="hash")
        db.session.add(user)
        db.session.commit()

        run = PredictionRun(
            filename="sample.csv",
            user_id=user.id,
            total_records=100,
            normal_count=80,
            attack_count=20
        )
        db.session.add(run)
        db.session.commit()

        threat = ThreatLog(
            run_id=run.id,
            user_id=user.id,
            row_index=12,
            protocol_type="tcp",
            service="http",
            flag="S0",
            src_bytes=120.0,
            dst_bytes=0.0,
            prediction="Attack",
            confidence=99.8
        )
        db.session.add(threat)
        db.session.commit()

        queried = ThreatLog.query.filter_by(run_id=run.id).first()
        assert queried is not None
        assert queried.confidence == 99.8
        assert queried.flag == "S0"
        assert queried.prediction == "Attack"

def test_soar_models(client):
    """Test SoarPolicy and IncidentAction tables and persistence."""
    from database import User, PredictionRun, ThreatLog, SoarPolicy, IncidentAction
    with app.app_context():
        unique_email = f"test_{uuid.uuid4().hex[:8]}@company.com"
        user = User(email=unique_email, password_hash="hash")
        db.session.add(user)
        db.session.commit()

        policy = SoarPolicy(
            user_id=user.id,
            name="Block SYN Floods",
            target_category="DoS",
            min_confidence=95.0,
            action_type="SYN_RATE_LIMIT",
            is_enabled=True
        )
        db.session.add(policy)
        db.session.commit()

        pol_query = SoarPolicy.query.filter_by(user_id=user.id).first()
        assert pol_query is not None
        assert pol_query.name == "Block SYN Floods"
        assert pol_query.action_type == "SYN_RATE_LIMIT"

        action = IncidentAction(
            user_id=user.id,
            threat_log_id=None,
            attack_label="Neptune",
            protocol_type="tcp",
            service="http",
            flag="S0",
            confidence=99.2,
            action_type="SYN_RATE_LIMIT",
            firewall_rule="iptables -A INPUT -p tcp --syn -j DROP",
            trigger_mode="AUTO_PLAYBOOK",
            status="ACTIVE"
        )
        db.session.add(action)
        db.session.commit()

        act_query = IncidentAction.query.filter_by(user_id=user.id).first()
        assert act_query is not None
        assert act_query.attack_label == "Neptune"
        assert act_query.firewall_rule == "iptables -A INPUT -p tcp --syn -j DROP"
        assert act_query.status == "ACTIVE"

def test_soar_engine_helpers(client):
    """Test firewall rule generation, default policy seeding, and playbook evaluation."""
    from app import generate_firewall_rule, ensure_default_policies, evaluate_soar_playbooks
    from database import User, ThreatLog, SoarPolicy, IncidentAction, PredictionRun

    # 1. Test generate_firewall_rule
    syn_rule = generate_firewall_rule('tcp', 'http', 'S0', 'SYN_RATE_LIMIT')
    assert '--dport 80' in syn_rule
    assert '--syn' in syn_rule
    assert 'iptables' in syn_rule

    quarantine_rule = generate_firewall_rule('tcp', 'ssh', 'SF', 'QUARANTINE_PORT')
    assert '--dport 22' in quarantine_rule
    assert 'DROP' in quarantine_rule

    generic_drop = generate_firewall_rule('tcp', 'other', 'REJ', 'DROP_FLOW')
    assert 'NEW,INVALID -j DROP' in generic_drop

    with app.app_context():
        unique_email = f"test_{uuid.uuid4().hex[:8]}@company.com"
        user = User(email=unique_email, password_hash="hash")
        db.session.add(user)
        db.session.commit()

        # 2. Test ensure_default_policies
        ensure_default_policies(user.id)
        policies = SoarPolicy.query.filter_by(user_id=user.id).all()
        assert len(policies) == 3
        policy_names = [p.name for p in policies]
        assert "Critical Intrusion Auto-Drop" in policy_names
        assert "SYN Flood / S0 Flag Rate-Limiter" in policy_names

        # 3. Test evaluate_soar_playbooks
        run = PredictionRun(
            filename="test.csv",
            user_id=user.id,
            total_records=1,
            normal_count=0,
            attack_count=1
        )
        db.session.add(run)
        db.session.commit()

        threat = ThreatLog(
            run_id=run.id,
            user_id=user.id,
            row_index=1,
            protocol_type="tcp",
            service="http",
            flag="S0",
            src_bytes=0.0,
            dst_bytes=0.0,
            prediction="Attack",
            confidence=98.5
        )
        db.session.add(threat)
        db.session.commit()

        action = evaluate_soar_playbooks(user.id, threat)
        assert action is not None
        assert action.user_id == user.id
        assert action.threat_log_id == threat.id
        assert "iptables" in action.firewall_rule

        # 4. Test evaluate_live_stream_soar
        from app import evaluate_live_stream_soar
        live_packet = {
            'prediction': 'Attack',
            'confidence': 97.5,
            'protocol_type': 'tcp',
            'service': 'ftp',
            'flag': 'S0'
        }
        res = evaluate_live_stream_soar(user.id, live_packet)
        assert res['mitigated'] is True
        assert res['is_new_rule'] is True
        assert res['action_id'] is not None

        # Test deduplication on subsequent identical packet
        res_dup = evaluate_live_stream_soar(user.id, live_packet)
        assert res_dup['mitigated'] is True
        assert res_dup['is_new_rule'] is False
        assert res_dup['action_id'] == res['action_id']

        # Normal packet should not mitigate
        normal_packet = {'prediction': 'Normal', 'confidence': 99.0}
        assert evaluate_live_stream_soar(user.id, normal_packet)['mitigated'] is False

def test_soar_rest_endpoints(client):
    """Test GET/POST SOAR policies and incident actions via REST API."""
    unique_email = f"test_{uuid.uuid4().hex[:8]}@company.com"
    client.post('/api/auth/register', json={'email': unique_email, 'password': 'password123'})
    login_res = client.post('/api/auth/login', json={'email': unique_email, 'password': 'password123'})
    token = login_res.get_json()['token']
    headers = {'Authorization': f'Bearer {token}'}

    # 1. GET policies (auto-seeds 3 default policies)
    res = client.get('/api/soar/policies', headers=headers)
    assert res.status_code == 200
    policies = res.get_json()
    assert len(policies) == 3

    # 2. Toggle policy
    policy_id = policies[0]['id']
    toggle_res = client.post(f'/api/soar/policies/{policy_id}/toggle', headers=headers)
    assert toggle_res.status_code == 200
    assert toggle_res.get_json()['is_enabled'] is False

    # 3. Create custom policy
    create_res = client.post('/api/soar/policies', headers=headers, json={
        'name': 'Custom SSH Jail',
        'target_category': 'SENSITIVE_SERVICE',
        'min_confidence': 90.0,
        'action_type': 'QUARANTINE_PORT',
        'is_enabled': True
    })
    assert create_res.status_code == 201

    # 4. Trigger manual mitigation
    mit_res = client.post('/api/soar/mitigate', headers=headers, json={
        'attack_label': 'Portsweep',
        'protocol_type': 'tcp',
        'service': 'ssh',
        'flag': 'SF',
        'confidence': 99.4,
        'action_type': 'QUARANTINE_PORT'
    })
    assert mit_res.status_code == 201
    action_id = mit_res.get_json()['id']

    # 5. GET incident actions
    actions_res = client.get('/api/soar/actions', headers=headers)
    assert actions_res.status_code == 200
    actions_list = actions_res.get_json()
    assert len(actions_list) >= 1

    # 6. Revoke action
    revoke_res = client.patch(f'/api/soar/actions/{action_id}/revoke', headers=headers)
    assert revoke_res.status_code == 200
    assert revoke_res.get_json()['status'] == 'REVOKED'

    # 7. GET SOAR overview
    overview_res = client.get('/api/soar/overview', headers=headers)
    assert overview_res.status_code == 200
    ov_data = overview_res.get_json()
    assert 'stats' in ov_data
    assert 'policies' in ov_data
    assert 'actions' in ov_data
    assert ov_data['stats']['total_mitigated'] >= 1
