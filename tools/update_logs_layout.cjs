const fs=require('fs');
const path='frontend/index.html';let s=fs.readFileSync(path,'utf8');
const start=s.indexOf('<div class="sim-bottom-panels">');
if(start>=0){const tags=/<\/?div\b[^>]*>/g;tags.lastIndex=start;let depth=0,m;while((m=tags.exec(s))){depth+=m[0].startsWith('</')?-1:1;if(!depth){s=s.slice(0,start)+s.slice(tags.lastIndex);break;}}}
s=s.replace(/<section id="tab-system-logs"[\s\S]*?<\/section>/,
`<section id="tab-system-logs" class="tab-pane">
<h1>System Logs</h1><p>Current simulation only. Latest 200 recorded events.</p>
<p id="simulation-log-status" role="status">No simulation events yet.</p>
<div class="card" style="overflow-x:auto;padding:16px"><h3>System Logs (Live)</h3>
<table class="table-dark"><thead><tr><th>Time</th><th>Level</th><th>Event</th><th>Flow</th><th>Prediction</th><th>Actual label</th><th>Confidence</th><th>Details</th></tr></thead>
<tbody id="simulation-log-body"></tbody></table></div></section>`);
fs.writeFileSync(path,s);
