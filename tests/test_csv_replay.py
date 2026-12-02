import csv
import json
import time
import pytest
from backend import create_app

def wait(client):
    for _ in range(150):
        status=client.get('/api/csv-replay').json
        if status['status'] not in {'running','stopping'}:return status
        time.sleep(.02)
    raise AssertionError('CSV replay did not finish')

@pytest.fixture
def client(tmp_path):
    scenarios=tmp_path/'scenarios';scenarios.mkdir()
    (scenarios/'catalog.json').write_text(json.dumps({'scenarios':[{'id':'mixed','file':'mixed.csv'}]}))
    with (scenarios/'mixed.csv').open('w',newline='') as stream:
        writer=csv.writer(stream)
        writer.writerow(['Destination Port','signal','Label','SourceFile','SourceRow'])
        writer.writerows([[80,1,'BENIGN','test.csv',2],[80,0,'DDoS','test.csv',3],
                          [80,1,'DoS','test.csv',4],[80,0,'BENIGN','test.csv',5]])
    class Model:
        ready=True;version='test';features=['Destination Port','signal']
        def predict(self,values):
            # Ground truth and provenance must never enter the classifier.
            assert set(values)=={'Destination Port','signal'}
            return ('PortScan',.9,.9) if values['signal'] else ('Benign',.9,.1)
    app=create_app({'TESTING':True,'API_KEY':None,'DETECTOR':Model(),
                    'DATABASE':str(tmp_path/'db.sqlite'),'SCENARIO_DIR':str(scenarios)})
    return app.test_client()

def test_csv_ground_truth_counts_and_persistence(client):
    result=client.post('/api/csv-replay',json={'scenario':'mixed','flowsPerSecond':25})
    assert result.status_code==202
    status=wait(client)
    assert status['status']=='completed',status
    assert status['processed']==4 and status['correct']==1 and status['incorrect']==3
    assert [status[k] for k in ('truePositive','trueNegative','falsePositive','falseNegative')]==[1,1,1,1]
    rows=client.get('/api/flows?source=csv').json['items']
    assert len(rows)==4
    assert rows[0]['groundTruth']=='Benign' and rows[0]['pred']=='PortScan'
    assert rows[0]['predictionCorrect'] is False
    assert rows[0]['srcIp']=='Unavailable' and rows[0]['metadataUnavailable']
    assert rows[0]['datasetRow']==2
    assert client.get('/api/stats').json['sources']['csv']==4
    logs=client.get('/api/simulation-logs').json['items']
    assert len(logs)==4
    assert all('srcIp' not in item and 'dstIp' not in item for item in logs)
    assert logs[0]['flowId']==rows[-1]['id']

def test_csv_limits_stop_and_validation(client):
    for options in [{'scenario':'../mixed'}, {'scenario':[]},{'scenario':'mixed','limit':1001},
                    {'scenario':'mixed','flowsPerSecond':0},{'scenario':'mixed','unexpected':True}]:
        assert client.post('/api/csv-replay',json=options).status_code==400
    assert client.post('/api/csv-replay',json={'scenario':'mixed','flowsPerSecond':1}).status_code==202
    assert client.post('/api/csv-replay',json={'scenario':'mixed'}).status_code==409
    assert client.post('/api/csv-replay/stop',json={}).status_code==200
    assert wait(client)['status']=='cancelled'
    client.post('/api/csv-replay',json={'scenario':'mixed','limit':1,'flowsPerSecond':25})
    result=wait(client)
    assert result['processed']==1 and result['total']==1
    assert client.get('/api/stats').json['totalTraffic']==1
    assert len(client.get('/api/flows').json['items'])==1
    assert len(client.get('/api/simulation-logs').json['items'])==1

def test_csv_invalid_features_fail_before_any_inference(client):
    directory=client.application.extensions['csv_replay'].directory
    path=directory/'mixed.csv'
    path.write_text(path.read_text().replace('80,1,','nan,1,',1))
    assert client.post('/api/csv-replay',json={'scenario':'mixed'}).status_code==400
    assert client.get('/api/stats').json['totalTraffic']==0
