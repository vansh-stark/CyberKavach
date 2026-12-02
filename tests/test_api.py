import pytest
from backend import create_app

@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "DATABASE": str(tmp_path / "db.sqlite"), "API_KEY": None, "MODEL_DIR": None})

@pytest.fixture
def client(app):
    return app.test_client()

def demo(client):
    assert client.patch('/api/settings', json={"simulationEnabled": True}).status_code == 200
    client.post('/api/scenario', json={"scenario": "ddos"})
    response = client.post('/api/simulation/step', json={})
    assert response.status_code == 201
    return response.json['packet']

def test_demo_persistence_stats_and_cursor(client, app):
    packet = demo(client)
    assert packet['source'] == 'simulation'
    assert packet['action'] == 'Alert'
    assert client.get('/api/stats').json['detectedThreats'] == 1
    assert client.get('/api/flows?after=1').json['items'] == []
    other = create_app({"TESTING": True, "DATABASE": app.config['DATABASE'], "MODEL_DIR": None, "API_KEY": None})
    assert other.test_client().get('/api/stats').json['totalTraffic'] == 1
    assert client.get('/api/stream/packet').json['packet']['id'] == packet['id']
    assert client.get('/api/stats').json['totalTraffic'] == 1  # GET never generates traffic

def test_simulation_requires_explicit_enable(client):
    assert client.post('/api/simulation/step', json={}).status_code == 409

def test_threat_lifecycle_and_dry_run(client):
    packet = demo(client)
    path = '/api/threats/' + str(packet['id'])
    assert client.patch(path, json={'status': 'resolved'}).status_code == 200
    assert client.get('/api/threats?status=resolved').json['items'][0]['id'] == packet['id']
    result = client.post(path + '/respond', json={'action': 'block'})
    assert result.status_code in (404,405)
    assert 'actions' not in client.get('/api/stats').json
    assert client.get('/api/logs').json[0]['event'] == 'threat_updated'

def test_auto_response_is_dry_run(client):
    assert client.patch('/api/settings', json={'autoRespond': True}).status_code == 400
    assert demo(client)['action'] == 'Alert'

@pytest.mark.parametrize('path,data', [
    ('/api/settings', {'autoRespond': 'true'}),
    ('/api/settings', {'confidenceThreshold': 2}),
    ('/api/settings', {'responseMode': 'live'}),
])
def test_bad_settings(client, path, data):
    assert client.patch(path, json=data).status_code == 400

def test_input_validation_and_missing_model(client):
    payload = {'srcIp': '192.0.2.1', 'dstIp': '198.51.100.2', 'srcPort': 1234,
               'dstPort': 443, 'proto': 'TCP', 'len': 64, 'features': {}}
    assert client.post('/api/flows', json=payload).status_code == 503
    payload['srcIp'] = '<script>alert(1)</script>'
    assert client.post('/api/flows', json=payload).status_code == 400
    assert client.post('/api/flows', json=[]).status_code == 400
    assert client.get('/api/flows?limit=0').status_code == 400
    assert client.get('/api/flows?after=-1').status_code == 400

def test_auth_origin_and_static_boundaries(app, client):
    assert client.get('/api/stats', headers={'Origin': 'https://evil.example'}).status_code == 403
    assert client.get('/api/stats', environ_base={'REMOTE_ADDR': '192.0.2.1'}).status_code == 403
    app.config['API_KEY'] = 'test-key'
    assert client.get('/api/stats').status_code == 401
    assert client.get('/api/stats', headers={'Authorization': 'Bearer test-key'}).status_code == 200
    assert client.get('/run.py').status_code == 404
    assert client.get('/').status_code == 200

def test_inference_route(tmp_path):
    class FakeDetector:
        ready, version, features = True, 'test', ['feature']
        def predict(self, features):
            assert features == {'feature': 2}
            return 'PortScan', 0.8, 0.9
    app = create_app({'TESTING': True, 'DATABASE': str(tmp_path / 'model.sqlite'),
                      'API_KEY': None, 'DETECTOR': FakeDetector()})
    client = app.test_client()
    result = client.post('/api/flows', json={'srcIp': '192.0.2.1', 'dstIp': '198.51.100.1',
        'srcPort': 1234, 'dstPort': 80, 'proto': 'TCP', 'len': 60, 'features': {'feature': 2}})
    assert result.status_code == 201
    assert result.json['source'] == 'model'
    assert result.json['modelVersion'] == 'test'
    assert result.json['attackProbability'] == 0.9
