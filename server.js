// Zero-dependency server: serves the UI and exposes the same rule engine over an API.
require('dotenv').config();
const http = require('http');
const fs = require('fs');
const path = require('path');
const engine = require('./public/engine.js');
const { secondOpinion } = require('./llm.js');

const PORT = process.env.PORT || 3000;
const PUBLIC = path.join(__dirname, 'public');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css' };

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); } });
  });
}

function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

http.createServer(async (req, res) => {
  if (req.method === 'POST' && req.url === '/api/analyze') {
    const { text, lang } = await readBody(req);
    const input = String(text || ''), l = ['hi', 'gu', 'en'].includes(lang) ? lang : 'en';
    let result = engine.analyze(input, l), ai = { status: 'off' };
    // Rules run first. The AI only adds a second opinion when rules did not already confirm a scam.
    if (result.level !== 'scam' && result.words >= 6) {
      const op = await secondOpinion(input);
      ai = { status: op.status };
      if (op.status === 'used' && op.extra.length) { result = engine.analyze(input, l, op.extra); ai.added = op.extra.map((x) => x.id); }
    } else if (result.level === 'scam') ai = { status: 'skipped' };
    return send(res, 200, Object.assign(result, { ai }));
  }
  if (req.method === 'POST' && req.url === '/api/transcribe') {
    // Audio upload transcription needs a speech-to-text provider key.
    if (!process.env.STT_API_KEY) {
      return send(res, 501, { error: 'key_not_set', message: 'Speech-to-text key not set. Paste the transcript instead.' });
    }
    return send(res, 501, { error: 'not_implemented', message: 'Connect your STT provider in server.js.' });
  }
  if (req.method === 'GET' && req.url === '/health') return send(res, 200, { ok: true });

  const urlPath = req.url.split('?')[0];
  const file = path.join(PUBLIC, urlPath === '/' ? 'index.html' : urlPath);
  if (!file.startsWith(PUBLIC) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404); return res.end('Not found');
  }
  res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
}).listen(PORT, () => console.log('ScamGuard running on port ' + PORT));
