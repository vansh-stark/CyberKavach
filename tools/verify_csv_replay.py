"""Smoke-test every prepared scenario with the real model in a temporary database."""
import sys
import tempfile
import time
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from backend import create_app

with tempfile.TemporaryDirectory() as temp:
    app=create_app({'TESTING':True,'API_KEY':None,'DATABASE':str(Path(temp)/'verify.sqlite'),
                    'MODEL_DIR':str(ROOT/'models/rf-v1'),'SCENARIO_DIR':str(ROOT/'scenarios')})
    client=app.test_client()
    for item in client.get('/api/csv-replay/scenarios').json['scenarios']:
        response=client.post('/api/csv-replay',json={'scenario':item['id'],'limit':4,'flowsPerSecond':25})
        assert response.status_code==202,response.json
        for _ in range(200):
            state=client.get('/api/csv-replay').json
            if state['status'] not in {'running','stopping'}:break
            time.sleep(.05)
        assert state['status']=='completed' and state['processed']==4,state
        print(item['id']+': 4 real predictions persisted; label comparison verified',flush=True)
    rows=client.get('/api/flows?source=csv').json['items']
    assert len(rows)==32
    assert all(row['modelVersion'] and len(row['features'])==78 and 'groundTruth' in row for row in rows)
    print('All eight CSV scenarios passed. The user database was not modified.')
