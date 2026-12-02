// Replace preview-only panels with persisted backend views.
document.addEventListener('DOMContentLoaded', () => {
    let logsBusy=false;
    const refreshLogs=async()=>{
        if(logsBusy)return;logsBusy=true;
        const generation=simulationGeneration;
        try{
            const data=await api('/simulation-logs');
            if(generation!==simulationGeneration)return;
            const body=document.getElementById('simulation-log-body');
            const terminal=document.getElementById('sim-terminal-output');
            if(terminal){terminal.replaceChildren();for(const item of [...data.items].reverse()){
                const line=document.createElement('div');line.className='term-line';
                line.textContent=new Date(item.timestamp).toLocaleTimeString()+' ['+item.level+'] '+(item.details || '').replace(/^CSV demo:\s*/,'');terminal.append(line);
            }if(document.getElementById('sim-autoscroll')?.checked)terminal.scrollTop=terminal.scrollHeight;}
            body.replaceChildren();
            for(const item of data.items){
                const tr=document.createElement('tr');
                const details=(item.details || '').replace(/^CSV demo:\s*/,'');
                for(const value of [new Date(item.timestamp).toLocaleString(),item.level,item.event,item.flowId,item.prediction,item.groundTruth,(item.confidence*100).toFixed(1)+'%',details]){
                    const td=document.createElement('td');td.textContent=value??'Unavailable';tr.append(td);
                }
                body.append(tr);
            }
            document.getElementById('simulation-log-status').textContent=data.items.length?`${data.items.length} recorded events shown.`:'No simulation events yet. Start a simulation to populate this log.';
        }catch(error){document.getElementById('simulation-log-status').textContent='Unable to load logs: '+error.message;}
        finally{logsBusy=false;}
    };
    refreshLogs();setInterval(refreshLogs,1500);
    const panel = (id, title) => {
        const node=document.getElementById('tab-'+id);
        node.replaceChildren();
        const heading=document.createElement('h2');heading.textContent=title;node.append(heading);
        return node;
    };
    const message=(node,text)=>{const p=document.createElement('p');p.textContent=text;node.append(p);};
    const table=(node,headers,rows)=>{
        const t=document.createElement('table');t.className='table-dark';
        const head=t.createTHead().insertRow();headers.forEach(h=>{const c=document.createElement('th');c.textContent=h;head.append(c);});
        const body=t.createTBody();
        rows.forEach(row=>{const tr=body.insertRow();row.forEach(value=>{const td=tr.insertCell();if(value instanceof Node)td.append(value);else td.textContent=value??'Unavailable';});});node.append(t);
    };
    const button=(label,fn)=>{
        const b=document.createElement('button');b.type='button';
        b.className='dashboard-action'+(label==='Resolve'?' dashboard-action-success':'');
        const icon=document.createElement('i');icon.className='fa-solid '+(label==='Refresh'?'fa-rotate-right':label==='Resolve'?'fa-check-double':'fa-check');icon.setAttribute('aria-hidden','true');
        b.append(icon,document.createTextNode(label));
        b.onclick=async()=>{b.disabled=true;b.setAttribute('aria-busy','true');try{await fn();}catch(e){alert(e.message);}finally{b.disabled=false;b.removeAttribute('aria-busy');}};return b;
    };
    const loadThreats=async()=>{
        const data=await api('/threats?limit=500');
        const node=panel('threat-detection','Threat management');
        message(node,'First 500 threats in the current simulation.');
        table(node,['ID','Attack','Source','Status','Actions'],data.items.map(f=>{
            const actions=document.createElement('div');
            actions.className='dashboard-actions';
            for(const status of ['acknowledged','resolved'])actions.append(button(status==='resolved'?'Resolve':'Acknowledge',async()=>{await api('/threats/'+f.id,'PATCH',{status});await loadThreats();}));
            return [f.id,f.pred,f.source==='csv'?'Simulation':f.source,f.status,actions];
        }));
        node.append(button('Refresh',loadThreats));
    };
    const loadAnalysis=async()=>{
        const stats=await api('/stats');const node=panel('attack-analysis','Stored attack distribution');
        table(node,['Attack category','Flows'],Object.entries(stats.attackDist));
        message(node,'Counts include replay demonstrations, not observed live attacks.');node.append(button('Refresh',loadAnalysis));
    };
    const loadModel=async()=>{
        const report=await api('/model/evaluation');
        const node=panel('model-performance','Trained model evaluation');
        table(node,['Class','Precision','Recall','F1','Samples'],Object.entries(report.end_to_end.classification_report)
            .filter(([k,v])=>typeof v==='object'&&!k.includes('avg')).map(([k,v])=>[k,...['precision','recall','f1-score'].map(m=>(v[m]*100).toFixed(2)+'%'),v.support]));
        message(node,'Confusion matrix: rows are actual labels; columns are predictions.');
        table(node,['Actual / predicted',...report.end_to_end.labels],report.end_to_end.confusion_matrix.map((r,i)=>[report.end_to_end.labels[i],...r]));
    };
    const insights=panel('ai-insights','AI Insights');
    message(insights,'Explain an individual model prediction. Green contributions lower the selected score; red contributions raise it.');
    const controls=document.createElement('div');controls.className='dashboard-actions';
    const picker=document.createElement('select');picker.className='form-control';picker.style.maxWidth='500px';picker.setAttribute('aria-label','Flow to explain');
    const explanation=document.createElement('div');explanation.className='insight-results';
    const insightStatus=document.createElement('p');insightStatus.setAttribute('role','status');
    let explanationRequest=0;
    const percent=value=>(100*value).toFixed(2)+'%';
    const contribution=value=>(value>=0?'+':'')+(100*value).toFixed(3)+' pp';
    async function explain(id){
        if(!id){insightStatus.textContent='Run a simulation and select a flow first.';return;}
        const request=++explanationRequest,generation=simulationGeneration;
        explanation.replaceChildren();insightStatus.textContent='Calculating feature contributions…';
        try{
            const result=await api('/flows/'+id+'/explanation');
            if(request!==explanationRequest||generation!==simulationGeneration)return;
            insightStatus.textContent=`Flow #${result.flowId} · Prediction: ${result.prediction} · ${result.method}`;
            for(const stage of result.stages){
                const card=document.createElement('div');card.className='card insight-card';
                const heading=document.createElement('h3');heading.textContent=stage.stage==='binary'?'Stage 1: Attack detection':'Stage 2: Attack type — '+stage.target;card.append(heading);
                message(card,`Explained score: ${stage.target}. Baseline ${percent(stage.baseline)} → flow score ${percent(stage.probability)}.`);
                if(stage.stage==='binary')message(card,'An attack probability of 50% or higher passes the flow to the attack-type classifier.');
                const scale=Math.max(...stage.features.map(f=>Math.abs(f.contribution)),.000001);
                table(card,['Feature','Observed value','Effect on score'],stage.features.map(f=>{
                    const effect=document.createElement('div');effect.className='insight-effect';
                    const label=document.createElement('span');label.textContent=contribution(f.contribution)+(f.contribution>=0?' · raises score':' · lowers score');
                    const bar=document.createElement('div');bar.className='insight-bar '+(f.contribution>=0?'positive':'negative');bar.style.width=(Math.abs(f.contribution)/scale*100)+'%';
                    effect.append(label,bar);return [f.feature,Number(f.value).toLocaleString(undefined,{maximumFractionDigits:4}),effect];
                }));
                message(card,'Remaining '+(stage.featureCount-stage.features.length)+' features: '+contribution(stage.otherContribution)+'. Contributions are probability percentage points (pp).');
                explanation.append(card);
            }
            message(explanation,result.note);
        }catch(error){if(request===explanationRequest)insightStatus.textContent=error.message;}
    }
    async function refreshInsights(){
        const data=await api('/insights/flows');const previous=picker.value;picker.replaceChildren();
        for(const f of data.items){const option=document.createElement('option');option.value=f.id;option.textContent=`#${f.id} · ${f.pred} · ${percent(f.conf)} · ${new Date(f.timestamp).toLocaleTimeString()}`;picker.append(option);}
        if(data.items.some(f=>String(f.id)===previous))picker.value=previous;
        insightStatus.textContent=data.items.length?'Select one of the latest 200 model predictions.':'No model predictions yet. Start a simulation first.';
    }
    controls.append(picker,button('Explain prediction',()=>explain(picker.value)),button('Refresh',refreshInsights));
    insights.append(controls,insightStatus,explanation);
    window.explainSelectedFlow=id=>{switchTab('ai-insights');explain(id);};
    let insightGeneration=simulationGeneration;
    setInterval(()=>{if(insightGeneration!==simulationGeneration){insightGeneration=simulationGeneration;explanationRequest++;explanation.replaceChildren();picker.replaceChildren();insightStatus.textContent='New simulation started. Refresh to select a flow.';}},500);
    const tasks=[loadThreats,loadAnalysis,loadModel];
    tasks.forEach(fn=>fn().catch(e=>console.error('Dashboard data:',e.message)));
    document.querySelectorAll('.nav-item').forEach(b=>b.addEventListener('click',()=>{
        const fn={'threat-detection':loadThreats,'attack-analysis':loadAnalysis,'model-performance':loadModel,'ai-insights':refreshInsights}[b.dataset.tab];
        if(fn)fn().catch(e=>alert(e.message));
    }));
});
