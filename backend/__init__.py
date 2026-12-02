import hmac
import json
import os
import random
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory
from flask_cors import CORS
from werkzeug.exceptions import HTTPException

from .db import close_db, get_db, init_db, settings
from .detection import Detector, ATTACKS
from .validation import flow_input, integer

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = {"normal": "Benign", "ddos": "DDoS", "portscan": "PortScan",
             "bruteforce": "BruteForce", "webattack": "WebAttack", "dos": "DoS", "bot": "Bot"}

def now():
    return datetime.now(timezone.utc).isoformat()

def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.from_mapping(
        DATABASE=str(ROOT / "instance" / "cyberkavach.sqlite3"),
        MAX_CONTENT_LENGTH=1024 * 1024,
        API_KEY=os.environ.get("CYBERKAVACH_API_KEY"),
        MODEL_DIR=os.environ.get("CYBERKAVACH_MODEL_DIR"),
        FRONTEND=str(ROOT / "frontend"),
        PCAP_DIR=os.environ.get("CYBERKAVACH_PCAP_DIR", str(ROOT / "captures")),
        SCENARIO_DIR=str(ROOT / 'scenarios'),
    )
    app.config.update(config or {})
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
    detector = app.config.get("DETECTOR") or Detector(app.config["MODEL_DIR"])
    app.extensions["detector"] = detector
    from .explanations import Explanations
    explanations=Explanations(detector)
    CORS(app, resources={r"/api/*": {"origins": ["http://localhost:5000", "http://127.0.0.1:5000"]}})

    @app.before_request
    def authorize():
        if not request.path.startswith("/api/") or request.method == "OPTIONS":
            return
        origin = request.headers.get("Origin")
        if origin and origin not in {"http://localhost:5000", "http://127.0.0.1:5000"}:
            abort(403, "Origin is not allowed")
        if app.config["API_KEY"]:
            token = request.headers.get("Authorization", "")
            if not hmac.compare_digest(token, "Bearer " + app.config["API_KEY"]):
                abort(401, "Bearer API key required")
        elif request.remote_addr not in {"127.0.0.1", "::1"}:
            abort(403, "Local-only mode: configure CYBERKAVACH_API_KEY for remote clients")

    @app.errorhandler(ValueError)
    def invalid(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    def body():
        data = request.get_json()
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def log(event, payload, level="INFO"):
        get_db().execute("INSERT INTO logs(timestamp,level,event,payload) VALUES(?,?,?,?)",
                         (now(), level, event, json.dumps(payload)))

    def save_flow(data, prediction, confidence, source, attack_probability=None):
        db = get_db()
        malicious = prediction != "Benign"
        severity = "high" if malicious else "info"
        packet = {**data, "timestamp": now(), "pred": prediction, "conf": confidence,
                  "source": source, "severity": severity, "action": "Alert" if malicious else "Observed",
                  "attackProbability": attack_probability, "modelVersion": detector.version if source != "simulation" else None,
                  "info": "Synthetic scenario label; not an ML prediction" if source == "simulation"
                  else ("Experimental PCAP prediction; feature parity with training is unvalidated" if source == "pcap"
                        else "Two-stage model prediction; select Explain prediction for feature contributions"),
                  "hexDump": "Raw packet bytes were not collected."}
        packet["time"] = packet["timestamp"][11:19]
        if source == 'csv':
            packet['info'] = 'CSV demo: actual '+data['groundTruth']+'; predicted '+prediction+('. Correct.' if data['predictionCorrect'] else '. Incorrect.')+' Connection metadata unavailable.'
        cursor = db.execute("INSERT INTO flows(timestamp,source,prediction,severity,payload) VALUES(?,?,?,?,?)",
                            (packet["timestamp"], source, prediction, severity, json.dumps(packet)))
        packet["id"] = cursor.lastrowid
        db.execute("UPDATE flows SET payload=? WHERE id=?", (json.dumps(packet), packet["id"]))
        log("flow_analyzed", {"flowId": packet["id"], "prediction": prediction, "source": source},
            "WARNING" if malicious else "INFO")
        db.commit()
        return packet

    def simulate(scenario):
        return save_flow({"srcIp": f"192.0.2.{random.randint(1,254)}", "dstIp": "198.51.100.10",
                          "srcPort": random.randint(30000,60000), "dstPort": 22 if scenario == "bruteforce" else 80,
                          "proto": "TCP", "len": 64, "features": {}}, SCENARIOS[scenario], 1.0, "simulation")

    def stats():
        db = get_db()
        boundary=settings().get("runStartId",0)
        counts = {row[0]: row[1] for row in db.execute("SELECT prediction,count(*) FROM flows WHERE id>? GROUP BY prediction",(boundary,))}
        total = sum(counts.values())
        traffic=db.execute('''SELECT
            COALESCE(SUM(COALESCE(json_extract(payload,'$.features."Total Fwd Packets"'),0)+COALESCE(json_extract(payload,'$.features."Total Backward Packets"'),0)),0),
            COALESCE(SUM(COALESCE(json_extract(payload,'$.features."Total Length of Fwd Packets"'),0)+COALESCE(json_extract(payload,'$.features."Total Length of Bwd Packets"'),0)),0)
            FROM flows WHERE id>?''',(boundary,)).fetchone()
        sources = {row[0]: row[1] for row in db.execute("SELECT source,count(*) FROM flows WHERE id>? GROUP BY source",(boundary,))}
        return {"totalTraffic": total, "detectedThreats": total - counts.get("Benign", 0),
                "totalPackets":traffic[0],"totalPayloadBytes":traffic[1],"runStartId":boundary,
                "attackDist": {key: counts.get(key, 0) for key in ATTACKS}, "sources": sources,
                "accuracy": None, "precision": None, "recall": None, "f1Score": None,
                "modelReady": detector.ready, "simulationEnabled": settings()["simulationEnabled"]}

    @app.get("/api/health")
    def health():
        get_db().execute("SELECT 1")
        return jsonify(status="ok", modelReady=detector.ready, captureEnabled=False)

    @app.get("/api/model")
    def model():
        return jsonify(ready=detector.ready, version=detector.version, features=detector.features,
                       localExplanationsAvailable=detector.ready)

    @app.get('/api/flows/<int:flow_id>/explanation')
    def explain_flow(flow_id):
        if not detector.ready:abort(503,'No trained model configured')
        row=get_db().execute('SELECT payload FROM flows WHERE id=? AND id>?',
                            (flow_id,settings().get('runStartId',0))).fetchone()
        if row is None:abort(404,'Flow not found in the current simulation')
        flow=json.loads(row[0])
        if flow.get('source')=='simulation':abort(422,'Synthetic labels are not model predictions')
        if flow.get('modelVersion')!=detector.version:abort(409,'Flow was produced by a different model version')
        try:return jsonify(explanations.explain(flow_id,flow['features']))
        except RuntimeError as error:abort(409,str(error))
        except ImportError:abort(503,'Install SHAP using requirements-ml.txt')

    @app.get('/api/insights/flows')
    def insight_flows():
        rows=get_db().execute("SELECT payload FROM flows WHERE id>? AND source!='simulation' ORDER BY id DESC LIMIT 200",
            (settings().get('runStartId',0),)).fetchall()
        return jsonify(items=[{key:json.loads(row[0]).get(key) for key in ('id','pred','conf','timestamp','source')} for row in rows])

    @app.get("/api/model/evaluation")
    def model_evaluation():
        report = getattr(detector, "evaluation", None)
        if report is None:
            abort(404, "No evaluation report available for the configured model")
        return jsonify(report)

    @app.get("/api/stats")
    def get_stats():
        return jsonify(stats())

    @app.post("/api/flows")
    def ingest():
        data = flow_input(body())
        if not detector.ready:
            abort(503, "No trained model configured. Supply trusted model pipelines and feature manifest.")
        prediction, confidence, attack_probability = detector.predict(data["features"])
        return jsonify(save_flow(data, prediction, confidence, "model", attack_probability)), 201

    @app.get("/api/flows")
    @app.get("/api/threats")
    def list_flows():
        try:
            limit, after = int(request.args.get("limit", 50)), int(request.args.get("after", 0))
        except ValueError:
            raise ValueError("limit and after must be integers")
        integer(limit, "limit", 1, 500)
        integer(after, "after", 0, 2**63-1)
        after=max(after,settings().get("runStartId",0))
        clauses, args = ["id > ?"], [after]
        if request.path.endswith("threats"):
            clauses.append("prediction != 'Benign'")
        for name, column, options in [("source", "source", {"model", "simulation", "pcap", "csv"}),
                                       ("status", "status", {"open", "acknowledged", "resolved"})]:
            value = request.args.get(name)
            if value:
                if value not in options:
                    raise ValueError(f"Invalid {name}")
                clauses.append(column + "=?")
                args.append(value)
        rows = get_db().execute("SELECT * FROM flows WHERE " + " AND ".join(clauses) +
                                " ORDER BY id ASC LIMIT ?", (*args, limit)).fetchall()
        items = [{**json.loads(row["payload"]), "status": row["status"]} for row in rows]
        return jsonify(items=items, nextCursor=rows[-1]["id"] if rows else after)

    @app.patch("/api/threats/<int:flow_id>")
    def update_threat(flow_id):
        data = body()
        if set(data) != {"status"} or not isinstance(data["status"], str) or data["status"] not in {"open", "acknowledged", "resolved"}:
            raise ValueError("status must be open, acknowledged or resolved")
        db = get_db()
        cursor = db.execute("UPDATE flows SET status=? WHERE id=? AND prediction != 'Benign'", (data["status"], flow_id))
        if not cursor.rowcount:
            abort(404, "Threat not found")
        log("threat_updated", {"flowId": flow_id, **data})
        db.commit()
        return jsonify(id=flow_id, **data)

    @app.get("/api/logs")
    def logs():
        try:
            limit = int(request.args.get("limit", 50))
        except ValueError:
            raise ValueError("limit must be an integer")
        integer(limit, "limit", 1, 500)
        return jsonify([{**dict(row), "payload": json.loads(row["payload"])} for row in
                        get_db().execute("SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,))])

    @app.get('/api/simulation-logs')
    def simulation_logs():
        boundary=settings().get('runStartId')
        if boundary is None:return jsonify(items=[])
        rows=get_db().execute('''SELECT l.id,l.timestamp,l.level,l.event,l.payload,
            f.payload AS flow FROM logs l JOIN flows f
            ON f.id=json_extract(l.payload,'$.flowId')
            WHERE f.id>? AND f.source='csv' ORDER BY l.id DESC LIMIT 200''',(boundary,)).fetchall()
        items=[]
        for row in rows:
            flow=json.loads(row['flow'])
            event=json.loads(row['payload'])
            items.append(dict(id=row['id'],timestamp=row['timestamp'],level=row['level'],
                event=row['event'],flowId=flow['id'],prediction=flow['pred'],
                groundTruth=flow.get('groundTruth'),confidence=flow['conf'],
                details=('Status: '+event['status']) if row['event']=='threat_updated' else flow['info']))
        return jsonify(items=items)

    @app.route("/api/settings", methods=["GET", "PATCH"])
    def policy():
        if request.method == "GET":
            return jsonify(simulationEnabled=settings()["simulationEnabled"])
        data = body()
        if set(data) - {"simulationEnabled"}:
            raise ValueError("Unknown setting")
        for key in ("simulationEnabled",):
            if key in data and type(data[key]) is not bool:
                raise ValueError(f"{key} must be boolean")
        updated = {**settings(), **data}
        get_db().execute("UPDATE settings SET payload=? WHERE id=1", (json.dumps(updated),))
        log("settings_updated", data)
        get_db().commit()
        return jsonify(simulationEnabled=updated["simulationEnabled"])

    @app.post("/api/scenario")
    def scenario():
        data = body()
        if set(data) != {"scenario"} or not isinstance(data["scenario"], str) or data["scenario"] not in SCENARIOS:
            raise ValueError("Invalid scenario")
        updated = {**settings(), "scenario": data["scenario"]}
        get_db().execute("UPDATE settings SET payload=? WHERE id=1", (json.dumps(updated),))
        log("scenario_changed", data)
        get_db().commit()
        return jsonify(success=True, **data)

    @app.post("/api/simulation/step")
    def simulation_step():
        if not settings()["simulationEnabled"]:
            abort(409, "Enable simulation explicitly through PATCH /api/settings")
        packet = simulate(settings()["scenario"])
        return jsonify(packet=packet, stats=stats()), 201

    @app.get("/api/stream/packet")
    def latest_packet():
        row = get_db().execute("SELECT payload FROM flows ORDER BY id DESC LIMIT 1").fetchone()
        return jsonify(packet=json.loads(row[0]) if row else None, stats=stats())

    from .replay import Replay
    replay = Replay(app, detector, save_flow)
    app.extensions['replay'] = replay

    from .csv_replay import CSVReplay
    csv_replay=CSVReplay(app,detector,save_flow)
    app.extensions['csv_replay']=csv_replay

    @app.get('/api/csv-replay/scenarios')
    def csv_scenarios():
        return jsonify(csv_replay.catalog())

    @app.get('/api/csv-replay')
    def csv_status():
        return jsonify(csv_replay.snapshot())

    @app.post('/api/csv-replay')
    def csv_start():
        data=body()
        if set(data)-{'scenario','limit','flowsPerSecond'}:raise ValueError('Unknown CSV replay option')
        limit=integer(data.get('limit',1000),'limit',1,1000)
        rate=integer(data.get('flowsPerSecond',5),'flowsPerSecond',1,25)
        try:return jsonify(csv_replay.start(data.get('scenario'),limit,rate)),202
        except RuntimeError as error:abort(409,str(error))

    @app.post('/api/csv-replay/stop')
    def csv_stop():
        return jsonify(csv_replay.stop())

    @app.get('/api/replay/files')
    def replay_files():
        return jsonify(items=replay.files())

    @app.get('/api/replay')
    def replay_status():
        return jsonify(replay.snapshot())

    @app.post('/api/replay')
    def replay_start():
        data=body()
        if set(data)-{'file','packetLimit','flowsPerSecond'}:
            raise ValueError('Unknown replay option')
        limit=integer(data.get('packetLimit',20000),'packetLimit',1,1000000)
        rate=integer(data.get('flowsPerSecond',10),'flowsPerSecond',1,100)
        try:
            return jsonify(replay.start(data.get('file'),limit,rate)),202
        except RuntimeError as error:
            abort(409,str(error))

    @app.post('/api/replay/stop')
    def replay_stop():
        return jsonify(replay.stop())

    @app.get("/")
    def index():
        return send_from_directory(app.config["FRONTEND"], "index.html")

    @app.get("/<path:filename>")
    def static_files(filename):
        if filename not in {"app.js", "style.css", "backend-client.js", "dashboard-data.js"}:
            abort(404)
        return send_from_directory(app.config["FRONTEND"], filename)

    return app
