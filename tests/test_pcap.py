import json
import threading
import time
from pathlib import Path
import pytest
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap, PcapNgWriter
from backend import create_app
from backend.pcap_features import extract, Packet, features
from tools.make_demo_pcap import packets

def progress():
    return {'packetsRead':0,'packetsSkipped':0,'packetLimitReached':False}

def test_feature_values_and_complete_model_schema():
    values=features([Packet(10,10,20,2,100,50,0),Packet(10.5,20,20,18,200,60,1),
                     Packet(11,30,20,16,100,70,0)],443)
    manifest=json.loads((Path(__file__).parents[1]/'models/rf-v1/manifest.json').read_text())
    assert set(values)==set(manifest['features'])
    assert values['Flow Duration']==1000000
    assert values['Total Fwd Packets']==2
    assert values['Total Backward Packets']==1
    assert values['Total Length of Fwd Packets']==40
    assert values['Fwd IAT Total']==1000000
    assert values['Flow Bytes/s']==60
    assert values['Init_Win_bytes_backward']==200
    assert values['Packet Length Variance']==pytest.approx(100)
    assert values['SYN Flag Count']==2
    assert values['Fwd Header Length.1']==40

@pytest.mark.parametrize('pcapng',[False,True])
def test_extract_bidirectional_and_packet_limits(tmp_path,pcapng):
    path=tmp_path/('sample.pcapng' if pcapng else 'sample.pcap')
    if pcapng:
        with PcapNgWriter(str(path)) as writer:
            for packet in packets(): writer.write(packet)
    else: wrpcap(str(path),packets())
    state=progress()
    flows=list(extract(path,100,threading.Event(),state))
    assert len(flows)==5
    assert flows[0]['packetCount']==6
    assert flows[0]['features']['Total Fwd Packets']==3
    assert flows[0]['features']['Total Backward Packets']==3
    assert flows[-1]['proto']=='UDP'
    state=progress()
    small=list(extract(path,2,threading.Event(),state))
    assert state['packetsRead']==2 and state['packetLimitReached']
    assert small[0]['packetCount']==2
    stop=threading.Event();stop.set()
    assert list(extract(path,100,stop,progress()))==[]

def wait_job(client):
    for _ in range(100):
        state=client.get('/api/replay').json
        if state['status'] not in {'running','stopping'}:return state
        time.sleep(.02)
    raise AssertionError('Replay did not finish')

def test_replay_api_persistence_stop_and_paths(tmp_path):
    folder=tmp_path/'captures';folder.mkdir()
    wrpcap(str(folder/'sample.pcap'),packets())
    (folder/'invalid.pcap').write_text('not pcap')
    class Model:
        ready=True;version='test';features=[]
        def predict(self,data):return 'Benign',.7,.3
    app=create_app({'TESTING':True,'DETECTOR':Model(),'API_KEY':None,
                    'DATABASE':str(tmp_path/'db.sqlite'),'PCAP_DIR':str(folder)})
    client=app.test_client()
    assert client.post('/api/replay',json={'file':'../sample.pcap'}).status_code==400
    assert client.post('/api/replay',json={'file':'invalid.pcap'}).status_code==400
    assert client.post('/api/replay',json={'file':'sample.pcap','packetLimit':0}).status_code==400
    response=client.post('/api/replay',json={'file':'sample.pcap','flowsPerSecond':100})
    assert response.status_code==202
    state=wait_job(client)
    assert state['status']=='completed',state
    assert state['flowsSaved']==5
    rows=client.get('/api/flows?source=pcap').json['items']
    assert len(rows)==5
    assert rows[0]['source']=='pcap' and rows[0]['modelVersion']=='test'
    assert rows[0]['featureParityValidated'] is False
    assert client.post('/api/replay',json={'file':'sample.pcap','flowsPerSecond':1}).status_code==202
    assert client.post('/api/replay',json={'file':'sample.pcap'}).status_code==409
    client.post('/api/replay/stop',json={})
    assert wait_job(client)['status']=='cancelled'
