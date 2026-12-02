const fs=require('fs');
let p='backend/__init__.py',s=fs.readFileSync(p,'utf8');
s=s.replace(/        policy = settings\(\)\r?\n        if source != 'pcap'[\s\S]*?        db.execute\("UPDATE flows/, '        db.execute("UPDATE flows');
s=s.replace(/                "actions": \{[\s\S]*?                "modelReady":/, '                "modelReady":');
s=s.replace('captureEnabled=False, responseMode="dry_run"','captureEnabled=False');
s=s.replace(/    @app.post\("\/api\/threats\/<int:flow_id>\/respond"\)[\s\S]*?    from \.replay import Replay/, '    from .replay import Replay');
s=s.replace('counts = {row[0]: row[1] for row in db.execute("SELECT prediction,count(*) FROM flows GROUP BY prediction")}','boundary=settings().get("runStartId",0)\n        counts = {row[0]: row[1] for row in db.execute("SELECT prediction,count(*) FROM flows WHERE id>? GROUP BY prediction",(boundary,))}');
s=s.replace('db.execute("SELECT source,count(*) FROM flows GROUP BY source")','db.execute("SELECT source,count(*) FROM flows WHERE id>? GROUP BY source",(boundary,))');
s=s.replace('clauses, args = ["id > ?"], [after]','after=max(after,settings().get("runStartId",0))\n        clauses, args = ["id > ?"], [after]');
s=s.replace('jsonify(**settings(), responseMode="dry_run")','jsonify(simulationEnabled=settings()["simulationEnabled"])');
s=s.replace('{"autoRespond", "confidenceThreshold", "simulationEnabled"}','{"simulationEnabled"}');
s=s.replace('for key in ("autoRespond", "simulationEnabled"):','for key in ("simulationEnabled",):');
s=s.replace(/        if "confidenceThreshold" in data:[\s\S]*?        updated =/, '        updated =');
s=s.replace('jsonify(**updated, responseMode="dry_run")','jsonify(simulationEnabled=updated["simulationEnabled"])');
fs.writeFileSync(p,s);
p='backend/db.py';s=fs.readFileSync(p,'utf8');s=s.replace(/CREATE TABLE IF NOT EXISTS responses \([\s\S]*?\);\r?\n/,'');s=s.replace('"autoRespond": False, "confidenceThreshold": 0.95,','"runStartId": 0,');fs.writeFileSync(p,s);
p='frontend/dashboard-data.js';s=fs.readFileSync(p,'utf8');s=s.replace('First 500 stored threats. Response actions are dry runs.','First 500 threats in the current simulation.');s=s.replace(/            actions.append\(button\('Record block dry run'.*\r?\n/,'');s=s.replace(/    const loadSettings=async\(\)=>\{[\s\S]*?    for\(const/, '    const loadSettings=async()=>{ const node=panel("settings","Simulation settings"); message(node,"Choose the scenario, count and speed on Start Simulation."); };\n    for(const');s=s.replace(/        \['geolocation'.*\r?\n/,'');fs.writeFileSync(p,s);
// Remove complete HTML elements while respecting nested divs/sections.
p='frontend/index.html';s=fs.readFileSync(p,'utf8');
function removeElement(pattern,tag){const match=pattern.exec(s);if(!match)return;const start=match.index;const re=new RegExp('<\\/?'+tag+'\\b[^>]*>','g');re.lastIndex=start;let depth=0,m;while((m=re.exec(s))){depth+=m[0].startsWith('</')?-1:1;if(!depth){s=s.slice(0,start)+s.slice(re.lastIndex);return;}}throw Error('Unbalanced '+tag);}
removeElement(/<button[^>]*data-tab="geolocation"[^>]*>/,'button');
removeElement(/<section[^>]*id="tab-geolocation"[^>]*>/,'section');
removeElement(/<div[^>]*class="card card-geolocation-preview"[^>]*>/,'div');
removeElement(/<div[^>]*class="card card-auto-response"[^>]*>/,'div');
const at=s.indexOf('id="spark-response"');if(at>=0){const begin=s.lastIndexOf('<div class="kpi-card',at);if(begin>=0){const escaped=s.slice(begin,s.indexOf('>',begin)+1);removeElement(new RegExp(escaped.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')),'div');}}
fs.writeFileSync(p,s);
