const fs=require('fs');
const path='frontend/index.html';let html=fs.readFileSync(path,'utf8');
for(const id of ['dashboard','live-traffic']){
    const pattern=new RegExp('(<section id="tab-'+id+'"[\\s\\S]*?)(<\\/section>)');
    html=html.replace(pattern,(_,content,end)=>{
        const updated=content.replace(/\s*<div class="time-control-group">[\s\S]*?<\/div>/,'');
        if(updated===content)throw Error('Time controls not found: '+id);
        return updated+end;
    });
}
fs.writeFileSync(path,html);
console.log('Removed time controls from Dashboard and Live Traffic.');
