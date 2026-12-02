const fs = require('fs');
const p = 'frontend/app.js';
let source = fs.readFileSync(p, 'utf8');
source = source.replace("const action = flow.conf > 0.95 ? 'Blocked' : (flow.conf > 0.92 ? 'IP Banned' : 'Throttled');", "const action = flow.action || 'Alert';");
source = source.replace("action: 'Blocked',", "action: flow.action || 'Alert',");
source = source.replace('<td><span class="badge-action blocked">Blocked</span></td>', '<td><span class="badge-action">${flow.action || "Alert"}</span></td>');
// Backend counters replace the temporary local increment after each batch.
fs.writeFileSync(p, source);
const html = 'frontend/index.html';
let page = fs.readFileSync(html, 'utf8');
page = page.replace('<script src="app.js"></script>', '<script src="app.js"></script>\n    <script src="backend-client.js"></script>');
fs.writeFileSync(html, page);
