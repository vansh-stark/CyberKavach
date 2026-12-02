"""Verify local explanations against saved real model predictions."""
import csv
import json
import sys
import tempfile
import time
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from backend import create_app

with tempfile.TemporaryDirectory() as temp:
    app=create_app({'TESTING':True,'API_KEY':None,'DATABASE':str(Path(temp)/'test.sqlite'),
                    'MODEL_DIR':str(ROOT/'models/rf-v1')})
    client=app.test_client()
    names=client.get('/api/model').json['features']
    for scenario in ('benign','ddos'):
        with (ROOT/'scenarios'/(scenario+'.csv')).open() as stream:row=next(csv.DictReader(stream))
        values={name:float(row[name]) for name in names}
        payload={'srcIp':'192.0.2.1','dstIp':'198.51.100.1','srcPort':51000,'dstPort':int(values['Destination Port']),
                 'proto':'TCP','len':0,'features':values}
        record=client.post('/api/flows',json=payload)
        assert record.status_code==201,record.json
        flow=record.json
        start=time.monotonic()
        result=client.get('/api/flows/'+str(flow['id'])+'/explanation')
        assert result.status_code==200,result.json
        result=result.json
        assert result['prediction']==flow['pred']
        assert len(result['stages'])==(1 if flow['pred']=='Benign' else 2)
        for stage in result['stages']:
            total=stage['baseline']+sum(f['contribution'] for f in stage['features'])+stage['otherContribution']
            assert abs(total-stage['probability'])<1e-5
            assert len(stage['features'])==8
        cached=client.get('/api/flows/'+str(flow['id'])+'/explanation')
        assert cached.json==result
        print(json.dumps({'scenario':scenario,'prediction':flow['pred'],'stages':len(result['stages']),
                           'seconds':round(time.monotonic()-start,2),'probabilityReconstruction':'passed'}),flush=True)
    assert client.get('/api/flows/999999/explanation').status_code==404
    print('Real-model explanation API, reconstruction and cache checks passed.')
