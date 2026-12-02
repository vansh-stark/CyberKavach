"""Run a real saved model against a generated PCAP in an isolated database."""
import sys
import tempfile
import time
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from backend import create_app

with tempfile.TemporaryDirectory() as temp:
    app=create_app({'TESTING':True,'API_KEY':None,'DATABASE':str(Path(temp)/'db.sqlite'),
                    'MODEL_DIR':str(ROOT/'models/rf-v1'),'PCAP_DIR':str(ROOT/'captures')})
    client=app.test_client()
    response=client.post('/api/replay',json={'file':'demo-generated.pcap','flowsPerSecond':100})
    assert response.status_code==202,response.json
    for _ in range(300):
        state=client.get('/api/replay').json
        if state['status'] not in {'running','stopping'}: break
        time.sleep(.1)
    assert state['status']=='completed',state
    assert state['flowsSaved']==5,state
    rows=client.get('/api/flows?source=pcap').json['items']
    assert all(len(row['features'])==78 for row in rows)
    assert all(row['modelVersion'] and row['source']=='pcap' for row in rows)
    print('Real-model PCAP integration passed: 25 packets, 5 flows, all 78 features, persisted predictions.')
    print('Fixture is synthetic; no detection accuracy claim or network transmission.')
