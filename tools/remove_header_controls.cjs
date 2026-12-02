const fs=require('fs');
const path='frontend/index.html';let html=fs.readFileSync(path,'utf8');
html=html.replace(/\s*<div class="notification-bell">[\s\S]*?<\/div>/,'');
html=html.replace(/\s*<i class="fa-solid fa-chevron-down dropdown-arrow"><\/i>/,'');
html=html.replace(/\s*<div class="attack-inject-group">[\s\S]*?<\/div>/,'');
html=html.replace('<!-- LIVE SHOWCASE & ATTACK INJECTION TOOLBAR -->','<!-- DATASET INFORMATION -->');
fs.writeFileSync(path,html);
for(const text of ['notification-bell','Live Showcase Injector:','attack-inject-group','dropdown-arrow']){
    if(html.includes(text))throw Error('Header control remains: '+text);
}
if(!html.includes('Vansh Bansal')||!html.includes('Administrator'))throw Error('Profile identity missing');
console.log('Removed header controls; administrator identity preserved.');
