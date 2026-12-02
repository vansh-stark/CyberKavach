const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const html=fs.readFileSync('frontend/index.html','utf8');
for(const id of ['sim-scenario','sim-volume','sim-rate','btn-start-sim','btn-stop-sim']){
    assert.equal((html.match(new RegExp('id="'+id+'"','g'))||[]).length,1);
}
for(const id of ['tab-settings','det-srcip','det-dstip','spark-live-ips'])assert(!html.includes('id="'+id+'"'));
const nodes=new Map();
const element=id=>{if(!nodes.has(id))nodes.set(id,{value:'',textContent:'',disabled:false,replaceChildren(){this.cleared=true;}});return nodes.get(id);};
element('sim-scenario').value='ddos';element('sim-volume').value='100';element('sim-rate').value='5';
const requests=[];
const context={console,performance,sessionStorage:{getItem(){return null;}},document:{getElementById:element,querySelector(){return null;},addEventListener(){}},
    isSimRunning:false,isStreamPaused:false,charts:{},dynamicStats:{},clearInterval(){},simInterval:null,
    fetch:async(url,options)=>{requests.push({url,options});return {ok:true,json:async()=>({startCursor:42})};}};
vm.createContext(context);
vm.runInContext(fs.readFileSync('frontend/backend-client.js','utf8'),context);
(async()=>{
    await context.startSimulation();
    assert.deepEqual(JSON.parse(requests[0].options.body),{scenario:'ddos',limit:100,flowsPerSecond:5});
    assert.equal(element('btn-start-sim').disabled,true);
    assert.equal(element('packet-stream-tbody').cleared,true);
    await context.stopSimulation();
    assert.equal(requests[1].url,'/api/csv-replay/stop');
    assert.equal(element('btn-start-sim').disabled,false);
    console.log('Simulation form wiring and removed-field checks passed.');
})().catch(e=>{console.error(e);process.exitCode=1;});
