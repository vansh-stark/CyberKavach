const fs=require('fs');
const path='frontend/index.html';let html=fs.readFileSync(path,'utf8');
function removeDiv(start){const tags=/<\/?div\b[^>]*>/g;tags.lastIndex=start;let depth=0,m;while((m=tags.exec(html))){depth+=m[0].startsWith('</')?-1:1;if(depth===0){html=html.slice(0,start)+html.slice(tags.lastIndex);return;}}throw Error('Unbalanced inspector');}
const hex=html.indexOf('<div class="card card-hex-view">');if(hex>=0)removeDiv(hex);
const fields=[['pred','Prediction'],['actual','Actual Label'],['conf','Model Confidence'],['dstport','Destination Port'],['duration','Flow Duration'],['forward','Forward Packets'],['backward','Backward Packets'],['average','Average Packet Size']];
const start=html.indexOf('<div class="details-spec-grid" id="selected-packet-details">');
if(start<0)throw Error('Inspector not found');
removeDiv(start);
html=html.slice(0,start)+'<div class="details-spec-grid" id="selected-packet-details">'+fields.map(([id,label])=>`<div class="spec-item"><span class="s-key">${label}</span><span class="s-val" id="det-${id}">Select a flow</span></div>`).join('\n')+'</div>'+html.slice(start);
html=html.replace('Bottom Inspection: Packet Details + Hex View + Flow Visualizer','Flow details and visualization');
html=html.replace('Selected Packet Details','Selected Flow Details');
html=html.replace('id="flow-src-port">Port: 44321','id="flow-src-port">Forward traffic');
html=html.replace('id="flow-dst-port">Port: 80','id="flow-dst-port">Select a flow');
html=html.replace('id="flow-banner">TCP (SYN)','id="flow-banner">Select a flow');
html=html.replace('id="flow-bytes-text">1514 bytes','id="flow-bytes-text">No flow selected');
fs.writeFileSync(path,html);
