// Overrides the original preview's synthetic live-data functions.
let backendCursor = 0;
let backendBusy = false;
let backendKey = sessionStorage.getItem('cyberkavach-api-key') || '';
let backendEvaluation = null;
let simulationGeneration=0;
let previousTrafficSample=null;

async function api(path, method = 'GET', data) {
    const response = await fetch('/api' + path, {
        method, headers: {'Content-Type': 'application/json',
            ...(backendKey ? {Authorization: 'Bearer ' + backendKey} : {})},
        ...(data === undefined ? {} : {body: JSON.stringify(data)})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Backend request failed');
    return result;
}

function backendStatus(message) {
    document.getElementById('backend-status').textContent = message;
}

function renderBackendStats(stats) {
    const now=performance.now();
    const bytes=stats.totalPayloadBytes || 0;
    let mbps=0;
    if(previousTrafficSample && previousTrafficSample.run===stats.runStartId && bytes>=previousTrafficSample.bytes){
        const seconds=(now-previousTrafficSample.time)/1000;
        if(seconds>0)mbps=(bytes-previousTrafficSample.bytes)*8/seconds/1e6;
    }
    previousTrafficSample={run:stats.runStartId,bytes,time:now};
    const packets=document.getElementById('live-packets-sec');
    if(packets)packets.textContent=(stats.totalPackets || 0).toLocaleString();
    const bandwidth=document.getElementById('live-bandwidth');
    if(bandwidth)bandwidth.textContent=mbps.toFixed(3)+' Mbps';
    if(charts.dashAttack){
        charts.dashAttack.data.labels=Object.keys(stats.attackDist);
        charts.dashAttack.data.datasets[0].data=Object.values(stats.attackDist);
        charts.dashAttack.update('none');
    }
    const legend=document.getElementById('actual-attack-distribution');
    if(legend){legend.replaceChildren();for(const [label,count] of Object.entries(stats.attackDist)){
        const row=document.createElement('div');row.textContent=label+': '+count.toLocaleString();legend.append(row);
    }}
    const attackTotal=document.getElementById('attack-total');
    if(attackTotal)attackTotal.textContent=stats.detectedThreats.toLocaleString();
    dynamicStats.totalTraffic = stats.totalTraffic;
    dynamicStats.detectedThreats = stats.detectedThreats;
    dynamicStats.attackCounts = stats.attackDist;
    const traffic = document.querySelector('.kpi-card .icon-green')?.closest('.kpi-card')?.querySelector('.kpi-value');
    const threats = document.querySelector('.kpi-card .icon-red')?.closest('.kpi-card')?.querySelector('.kpi-value');
    if (traffic) traffic.textContent = stats.totalTraffic.toLocaleString();
    if (threats) threats.textContent = stats.detectedThreats.toLocaleString();
    backendStatus(`Backend connected | Model: ${stats.modelReady ? 'loaded' : 'not configured'} | ` +
        `Current simulation: ${stats.totalTraffic} flows` +
        (backendEvaluation ? ` | Offline holdout: binary attack F1 ${(backendEvaluation.binary.classification_report.ATTACK['f1-score'] * 100).toFixed(2)}%, end-to-end macro F1 ${(backendEvaluation.end_to_end.classification_report['macro avg']['f1-score'] * 100).toFixed(2)}% (not live accuracy)` : ''));
}

processSingleIncomingFlow = async function () {
    if (isStreamPaused || backendBusy) return;
    backendBusy = true;
    const generation=simulationGeneration;
    try {
        const result = await api('/flows?after=' + backendCursor + '&limit=100');
        if(generation!==simulationGeneration)return;
        for (const flow of result.items) applyFlowToDashboard(flow);
        backendCursor = result.nextCursor;
        const stats = await api('/stats');
        if(generation!==simulationGeneration)return;
        if (stats.modelReady && !backendEvaluation) {
            try { backendEvaluation = await api('/model/evaluation'); }
            catch (_) { /* Models without an evaluation report remain usable. */ }
        }
        renderBackendStats(stats);
    } catch (error) {
        backendStatus('Backend error: ' + error.message);
    } finally { backendBusy = false; }
};

setLiveScenario = async function (scenario, button) {
    try {
        await api('/scenario', 'POST', {scenario});
        currentScenario = scenario;
        const select=document.getElementById('sim-scenario');
        if(select) select.value=scenario==='normal'?'benign':scenario;
        document.querySelectorAll('.btn-scenario').forEach(b => b.classList.remove('active'));
        button?.classList.add('active');
    } catch (error) { backendStatus(error.message); }
};

startLiveTrafficTick = function () {
    clearInterval(liveStreamInterval);
    liveStreamInterval = setInterval(processSingleIncomingFlow, 1800);
    for (const id of ['live-packets-sec', 'live-bandwidth']) {
        const element = document.getElementById(id);
        if (element) element.textContent = id === 'live-bandwidth' ? '0.000 Mbps' : '0';
    }
    processSingleIncomingFlow();
};

startSimulation = async function () {
    if (isSimRunning) return;
    isSimRunning = true;
    try {
        const started=await api('/csv-replay','POST',{
            scenario:document.getElementById('sim-scenario').value,
            limit:Number(document.getElementById('sim-volume').value),
            flowsPerSecond:Number(document.getElementById('sim-rate').value)
        });
        simulationGeneration++;
        previousTrafficSample=null;
        document.getElementById('sim-terminal-output')?.replaceChildren();
        const explainButton=document.getElementById('explain-selected-flow');
        if(explainButton)explainButton.disabled=true;
        document.getElementById('simulation-log-body')?.replaceChildren();
        document.getElementById('simulation-log-status').textContent='Waiting for events from the new simulation...';
        backendCursor=started.startCursor;
        for(const id of ['packet-stream-tbody','dashboard-threats-tbody','logs-tbody'])document.getElementById(id)?.replaceChildren();
        for(const chart of Object.values(charts)){
            for(const dataset of chart.data.datasets)dataset.data=dataset.data.map(()=>0);
            chart.update('none');
        }
        renderBackendStats({totalTraffic:0,detectedThreats:0,attackDist:{},sources:{},modelReady:true});
        document.getElementById('btn-start-sim').disabled = true;
        document.getElementById('btn-stop-sim').disabled = false;
        document.getElementById('simulation-message').textContent='Starting simulation...';
    } catch (error) { isSimRunning = false; document.getElementById('simulation-message').textContent=error.message; }
};

stopSimulation = async function () {
    isSimRunning = false;
    clearInterval(simInterval);
    document.getElementById('btn-start-sim').disabled = false;
    document.getElementById('btn-stop-sim').disabled = true;
    document.getElementById('sim-status-text').textContent = 'Stopped';
    try { await api('/csv-replay/stop', 'POST', {}); }
    catch (error) { backendStatus(error.message); }
};

document.addEventListener('DOMContentLoaded', () => {
    const select=document.getElementById('sim-scenario');
    const message=document.getElementById('simulation-message');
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
});
