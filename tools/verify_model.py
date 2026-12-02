"""Exercise the saved real model through the API, using a disposable database."""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from backend import create_app

directory = ROOT / 'models' / 'rf-v1'
with tempfile.TemporaryDirectory() as temporary:
    app = create_app({'TESTING': True, 'API_KEY': None, 'MODEL_DIR': str(directory),
                      'DATABASE': str(Path(temporary) / 'smoke.sqlite')})
    client = app.test_client()
    assert client.get('/api/health').json['modelReady']
    payload = json.loads((directory / 'sample_flow.json').read_text())
    response = client.post('/api/flows', json=payload)
    assert response.status_code == 201, response.json
    assert response.json['source'] == 'model'
    assert client.get('/api/stats').json['totalTraffic'] == 1
    assert client.get('/api/model/evaluation').status_code == 200
    payload['features'].pop(next(iter(payload['features'])))
    assert client.post('/api/flows', json=payload).status_code == 400
    print(json.dumps({'modelReady': True, 'featureCount': len(client.get('/api/model').json['features']),
                      'apiPrediction': response.json['pred'], 'confidence': response.json['conf'],
                      'attackProbability': response.json['attackProbability'],
                      'schemaValidation': 'passed', 'persistence': 'passed'}, indent=2))
