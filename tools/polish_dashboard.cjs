const fs=require('fs');
let p='frontend/dashboard-data.js',s=fs.readFileSync(p,'utf8');
s=s.split('\n').filter(line=>!line.includes('message(node,`${model.version}')).join('\n');
fs.writeFileSync(p,s);
p='frontend/index.html';s=fs.readFileSync(p,'utf8');
s=s.replace(/<button[^>]*id="simulation-api-key"[^>]*>Set API key<\/button>/,'');
fs.writeFileSync(p,s);
