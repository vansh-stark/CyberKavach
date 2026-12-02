import csv
import json
import math
import threading
import uuid
from copy import deepcopy
from pathlib import Path

LABELS={'BENIGN','DoS','DDoS','PortScan','BruteForce','WebAttack','Bot'}

class CSVReplay:
    def __init__(self,app,detector,save_flow):
        self.app,self.detector,self.save_flow=app,detector,save_flow
        self.directory=Path(app.config['SCENARIO_DIR']).resolve()
        self.lock=threading.Lock()
        self.state={'status':'idle'}
        self.stop_event=threading.Event()

    def catalog(self):
        path=self.directory/'catalog.json'
        if not path.exists():return {'scenarios':[]}
        return json.loads(path.read_text())

    def snapshot(self):
        with self.lock:return deepcopy(self.state)

    def start(self,scenario,limit,rate):
        if not self.detector.ready:raise ValueError('Trained model is not loaded')
        if not isinstance(scenario,str):raise ValueError('scenario must be a string')
        catalog=self.catalog()
        item=next((s for s in catalog['scenarios'] if s['id']==scenario),None)
        if item is None:raise ValueError('Unknown CSV scenario')
        path=(self.directory/item['file']).resolve()
        if path.parent!=self.directory:raise ValueError('Invalid scenario path')
        rows=[]
        with path.open(newline='',encoding='utf-8') as stream:
            reader=csv.DictReader(stream)
            expected=set(self.detector.features)|{'Label','SourceFile','SourceRow'}
            if set(reader.fieldnames or [])!=expected:raise ValueError('Scenario feature schema does not match model')
            for row in reader:
                if len(rows)>=limit:break
                values={name:float(row[name]) for name in self.detector.features}
                if not all(math.isfinite(v) for v in values.values()):raise ValueError('Non-finite scenario feature')
                if row['Label'] not in LABELS:raise ValueError('Unsupported ground-truth label')
                rows.append((values,row['Label'],row['SourceFile'],int(row['SourceRow'])))
        if not rows:raise ValueError('Scenario has no flows')
        with self.lock:
            if self.state['status'] in {'running','stopping'}:raise RuntimeError('A CSV replay is already running')
            from .db import get_db, settings
            db=get_db()
            boundary=db.execute('SELECT COALESCE(MAX(id),0) FROM flows').fetchone()[0]
            policy=settings()
            policy['runStartId']=boundary
            db.execute('UPDATE settings SET payload=? WHERE id=1',(json.dumps(policy),))
            db.commit()
            self.stop_event=threading.Event()
            self.state={'id':uuid.uuid4().hex,'startCursor':boundary,'status':'running','scenario':scenario,'total':len(rows),
                'processed':0,'correct':0,'incorrect':0,'truePositive':0,'trueNegative':0,
                'falsePositive':0,'falseNegative':0,'classificationAccuracy':None,
                'flowsPerSecond':rate,'error':None,'purpose':'Training-corpus demonstration; not independent evaluation'}
            threading.Thread(target=self._run,args=(rows,rate),daemon=True).start()
        return self.snapshot()

    def stop(self):
        with self.lock:
            if self.state['status']=='running':
                self.state['status']='stopping'
                self.stop_event.set()
        return self.snapshot()

    def _run(self,rows,rate):
        try:
            for values,label,filename,line in rows:
                if self.stop_event.is_set():break
                # Only numeric model features cross the inference boundary.
                prediction,confidence,attack_probability=self.detector.predict(values)
                actual='Benign' if label=='BENIGN' else label
                correct=prediction==actual
                attack=actual!='Benign';detected=prediction!='Benign'
                outcome=('truePositive' if detected else 'falseNegative') if attack else ('falsePositive' if detected else 'trueNegative')
                flow={'srcIp':'Unavailable','dstIp':'Unavailable','srcPort':0,
                    'dstPort':int(values.get('Destination Port',0)),'proto':'OTHER','len':0,
                    'features':values,'groundTruth':actual,'predictionCorrect':correct,'detectionOutcome':outcome,
                    'metadataUnavailable':True,'datasetFile':filename,'datasetRow':line,
                    'replayId':self.state['id'],'scenario':self.state['scenario']}
                with self.app.app_context():self.save_flow(flow,prediction,confidence,'csv',attack_probability)
                with self.lock:
                    self.state['processed']+=1
                    self.state['correct' if correct else 'incorrect']+=1
                    self.state[outcome]+=1
                    self.state['classificationAccuracy']=self.state['correct']/self.state['processed']
                if self.stop_event.wait(1/rate):break
            with self.lock:self.state['status']='cancelled' if self.stop_event.is_set() else 'completed'
        except Exception as error:
            self.app.logger.exception('CSV replay failed')
            with self.lock:
                self.state['status']='failed';self.state['error']=str(error)[:300]
