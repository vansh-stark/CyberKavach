const fs=require('fs');
let p='frontend/app.js',s=fs.readFileSync(p,'utf8');
s=s.replace('    initGeoCharts();','');
s=s.replace(/function initGeoCharts\(\) \{[\s\S]*?\/\/ ================= UTILITIES/, '// ================= UTILITIES');
s=s.replace(/^.*createSparkline\('spark-response'.*\r?\n/m,'');
s=s.replace('const newNorm = 30000 + Math.floor(Math.random() * 5000);','const newNorm = dynamicStats.totalTraffic-dynamicStats.detectedThreats;');
s=s.replace('const newMal = isMal ? 6000 + Math.floor(Math.random() * 3000) : 3200 + Math.floor(Math.random() * 1000);','const newMal = dynamicStats.detectedThreats;');
s=s.replace('datasetNorm.push(28000 + Math.floor(Math.random() * 8000));','datasetNorm.push(dynamicStats.totalTraffic-dynamicStats.detectedThreats);');
s=s.replace('datasetMal.push(isMal ? 5500 + Math.floor(Math.random() * 2500) : 3000 + Math.floor(Math.random() * 1000));','datasetMal.push(dynamicStats.detectedThreats);');
fs.writeFileSync(p,s);
p='frontend/index.html';s=fs.readFileSync(p,'utf8');
s=s.replace(/<section id="tab-settings"[\s\S]*?<\/section>/,'<section id="tab-settings" class="tab-pane"></section>');
s=s.replace('Automated Mitigation: Port Throttled','Detection recorded');
s=s.replace(/<div class="kpi-grid">[\s\S]*?<!-- Charts Row: Traffic Area \+ Attack Donut -->/,
    '<div class="kpi-grid">'+[['green','Total Network Traffic'],['red','Detected Threats']].map(([color,label])=>
        `<div class="kpi-card"><div class="kpi-header"><div class="kpi-icon icon-${color}"></div></div><div class="kpi-body"><span class="kpi-label">${label}</span><div class="kpi-value">0</div><span class="kpi-sub">Current simulation flows</span></div></div>`).join('')+'</div><!-- Charts Row: Traffic Area + Attack Donut -->');
s=s.replace(/<section id="tab-ai-insights"[\s\S]*?<\/section>/,'<section id="tab-ai-insights" class="tab-pane"></section>');
s=s.replace('Real-time overview of network health, AI threat detections, and automated mitigations','Overview of traffic and threat detections in the current simulation');
fs.writeFileSync(p,s);
