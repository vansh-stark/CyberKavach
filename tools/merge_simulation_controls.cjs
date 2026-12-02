const fs=require('fs');
let p='frontend/index.html',s=fs.readFileSync(p,'utf8');
function removeAt(start,tag){if(start<0)return;const re=new RegExp('<\\/?'+tag+'\\b[^>]*>','g');re.lastIndex=start;let depth=0,m;while((m=re.exec(s))){depth+=m[0].startsWith('</')?-1:1;if(depth===0){s=s.slice(0,start)+s.slice(re.lastIndex);return;}}throw Error('Unbalanced '+tag);}
let m=/<button[^>]*data-tab="settings"[^>]*>/.exec(s);if(m)removeAt(m.index,'button');
s=s.replace(/<section id="tab-settings"[\s\S]*?<\/section>/,'');
let at=s.indexOf('id="spark-live-ips"');if(at>=0)removeAt(s.lastIndexOf('<div class="kpi-card',at),'div');
s=s.replace(/<th[^>]*>\s*(Source IP|Destination IP|Source|Destination)\s*<\/th>/g,'');
for(const id of ['dashboard-threats-tbody','packet-stream-tbody'])s=s.replace(new RegExp('(<tbody id="'+id+'"[^>]*>)[\\s\\S]*?<\\/tbody>'),'$1</tbody>');
s=s.replace(/<div class="spec-item">[^\n]*id="det-(srcip|dstip)"[^\n]*<\/div>/g,'');
s=s.replace(/<div class="node-ip" id="flow-(src|dst)-ip">[^<]*<\/div>/g,'');
s=s.replace('2.57M records | 66 features','8 scenarios | 78 features');
s=s.replace(/<label class="sim-radio-card">\s*<input type="radio" name="sim-type" value="custom">[\s\S]*?<\/label>/,'');
s=s.replace(/<div class="sim-form">[\s\S]*?<!-- Simulation Controls -->/,
`<div class="sim-form">
<div class="form-group"><label for="sim-scenario">Scenario</label><select id="sim-scenario" class="form-control"></select></div>
<div class="form-group"><label for="sim-volume">Flows</label><input id="sim-volume" class="form-control" type="number" min="1" max="1000" value="1000"></div>
<div class="form-group"><label for="sim-rate">Flows per second</label><input id="sim-rate" class="form-control" type="number" min="1" max="25" value="5"></div>
<p>Demonstration scenarios. Data provenance and evaluation limitations are documented in the project README.</p>
</div></div><!-- Simulation Controls -->`);
s=s.replace('<div class="sim-status-list">','<p id="backend-status" role="status">Connecting...</p><p id="simulation-message" role="status">Loading scenarios...</p><p id="simulation-metrics"></p><button type="button" id="simulation-api-key" class="btn">Set API key</button><div class="sim-status-list">');
s=s.replace('Packets Processed','Flows Processed');
fs.writeFileSync(p,s);
p='frontend/app.js';s=fs.readFileSync(p,'utf8');
s=s.replace(/^.*document.getElementById\('(det-srcip|det-dstip|flow-src-ip|flow-dst-ip)'\).*\r?\n/gm,'');
s=s.replace(/^.*createSparkline\('spark-live-ips'.*\r?\n/gm,'');
s=s.replace(/\s*<td>\$\{(?:flow|p)\.(?:srcIp|dstIp)\}<\/td>/g,'');
fs.writeFileSync(p,s);
p='frontend/dashboard-data.js';s=fs.readFileSync(p,'utf8');
s=s.replace(/    const loadSettings=async\(\)=>\{[^\n]*\};\r?\n/,'');
s=s.replace(',loadSettings','').replace(",'settings':loadSettings",'');
fs.writeFileSync(p,s);
p='frontend/backend-client.js';s=fs.readFileSync(p,'utf8');
const start=s.indexOf("document.addEventListener('DOMContentLoaded'");s=s.slice(0,start);
s=s.replaceAll('csv-scenario','sim-scenario').replaceAll('csv-limit','sim-volume').replaceAll('csv-rate','sim-rate').replaceAll('csv-status','simulation-message');
s+=`document.addEventListener('DOMContentLoaded', () => {
    const select=document.getElementById('sim-scenario');
    const message=document.getElementById('simulation-message');
    document.getElementById('simulation-api-key').onclick=()=>{
        const key=prompt('API key for this browser session');
        if(key!==null){backendKey=key;sessionStorage.setItem('cyberkavach-api-key',key);loadScenarios();}
    };
    function syncType(){
        const kind=select.value==='mixed'?'mixed':select.value==='benign'?'normal':'specific';
        document.querySelectorAll('input[name="sim-type"]').forEach(r=>{r.checked=r.value===kind;r.closest('label').classList.toggle('active',r.checked);});
    }
    select.onchange=syncType;
    document.querySelectorAll('input[name="sim-type"]').forEach(r=>r.addEventListener('change',()=>{
        select.value=r.value==='mixed'?'mixed':r.value==='normal'?'benign':'ddos';syncType();
    }));
    async function loadScenarios(){
        try{const data=await api('/csv-replay/scenarios');select.replaceChildren();
            for(const item of data.scenarios){const option=document.createElement('option');option.value=item.id;option.textContent=item.title;select.append(option);}
            select.value='mixed';syncType();message.textContent='Ready to start.';
        }catch(e){message.textContent=e.message;}
    }
    loadScenarios();
    let busy=false;
    setInterval(async()=>{
        if(busy)return;busy=true;
        try{
            const job=await api('/csv-replay');isSimRunning=['running','stopping'].includes(job.status);
            document.getElementById('btn-start-sim').disabled=isSimRunning;
            document.getElementById('btn-stop-sim').disabled=!isSimRunning;
            if(job.status!=='idle'){
                message.textContent=job.status+': '+job.processed+'/'+job.total+' flows'+(job.error?' — '+job.error:'');
                document.getElementById('sim-status-text').textContent=job.status;
                document.getElementById('sim-packets-text').textContent=job.processed+' / '+job.total;
                document.getElementById('sim-scenario-text').textContent=job.scenario;
                document.getElementById('simulation-metrics').textContent='Correct classes: '+job.correct+' | Incorrect: '+job.incorrect+' | False alarms: '+job.falsePositive+' | Missed attacks: '+job.falseNegative;
            }
        }catch(e){message.textContent=e.message;}finally{busy=false;}
    },1000);
    for(const id of ['packet-stream-tbody','dashboard-threats-tbody'])document.getElementById(id)?.replaceChildren();
    startLiveTrafficTick();
});\n`;
fs.writeFileSync(p,s);
