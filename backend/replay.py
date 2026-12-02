"""Single-worker offline file replay; never transmits packets."""
import threading
import uuid
from pathlib import Path
from .pcap_features import extract, EXTRACTOR

class Replay:
    def __init__(self, app, detector, save_flow):
        self.app, self.detector, self.save_flow = app, detector, save_flow
        self.directory=Path(app.config['PCAP_DIR']).resolve()
        self.directory.mkdir(parents=True,exist_ok=True)
        self.lock=threading.Lock()
        self.stop_event=threading.Event()
        self.state={'status':'idle'}

    def files(self):
        return [{'name':p.name,'bytes':p.stat().st_size} for p in sorted(self.directory.iterdir())
                if p.is_file() and p.suffix.lower() in {'.pcap','.pcapng'} and p.resolve().parent==self.directory]

    def snapshot(self):
        with self.lock: return dict(self.state)

    def start(self,name,limit,rate):
        if not self.detector.ready: raise ValueError('Load a trained model before starting replay')
        if not isinstance(name,str) or name not in {item['name'] for item in self.files()}:
            raise ValueError('Select a file from GET /api/replay/files')
        path=(self.directory/name).resolve()
        with path.open('rb') as stream:
            if stream.read(4) not in {b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d',b'\x0a\x0d\x0d\x0a'}:
                raise ValueError('File is not a PCAP or PCAPNG capture')
        with self.lock:
            if self.state['status'] in {'running','stopping'}: raise RuntimeError('A replay is already running')
            self.stop_event=threading.Event()
            self.state={'id':uuid.uuid4().hex,'status':'running','file':name,'packetsRead':0,
                        'packetsSkipped':0,'flowsSaved':0,'packetLimit':limit,'packetLimitReached':False,
                        'flowsPerSecond':rate,'extractor':EXTRACTOR,'featureParityValidated':False,
                        'error':None,'networkTransmission':False}
            threading.Thread(target=self._run,args=(path,limit,rate),daemon=True).start()
        return self.snapshot()

    def stop(self):
        with self.lock:
            if self.state['status']=='running':
                self.state['status']='stopping'
                self.stop_event.set()
        return self.snapshot()

    def _run(self,path,limit,rate):
        try:
            for flow in extract(path,limit,self.stop_event,self.state):
                if self.stop_event.is_set(): break
                prediction,confidence,attack_probability=self.detector.predict(flow['features'])
                flow['replayId']=self.state['id']
                with self.app.app_context():
                    self.save_flow(flow,prediction,confidence,'pcap',attack_probability)
                self.state['flowsSaved']+=1
                if self.stop_event.wait(1/rate): break
            with self.lock:
                self.state['status']='cancelled' if self.stop_event.is_set() else 'completed'
        except Exception as error:
            self.app.logger.exception('PCAP replay failed')
            with self.lock:
                self.state['status']='failed'
                self.state['error']=str(error)[:300]
