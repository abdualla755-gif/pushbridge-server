// PushBridge server — zero dependencies, Node.js >= 18
// Serves the control website, stores messages/replies, sends FCM push (HTTP v1).
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const ACCESS_KEY = process.env.ACCESS_KEY || '';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

// ---------- Firebase service account ----------
function loadServiceAccount() {
  try {
    if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON)
      return JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
    const p = process.env.FIREBASE_SERVICE_ACCOUNT || path.join(__dirname, 'service-account.json');
    if (fs.existsSync(p)) return JSON.parse(fs.readFileSync(p, 'utf8'));
  } catch (e) { console.error('service account load error:', e.message); }
  return null;
}
const SA = loadServiceAccount();
let cachedToken = null, cachedTokenExp = 0;

const b64url = (buf) => Buffer.from(buf).toString('base64url');

async function getAccessToken() {
  if (cachedToken && Date.now() < cachedTokenExp - 60000) return cachedToken;
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: SA.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600,
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(`${header}.${claims}`);
  const jwt = `${header}.${claims}.${b64url(signer.sign(SA.private_key))}`;
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt,
    }),
  });
  const json = await res.json();
  if (!res.ok) throw new Error('OAuth failed: ' + JSON.stringify(json));
  cachedToken = json.access_token;
  cachedTokenExp = Date.now() + (json.expires_in || 3600) * 1000;
  return cachedToken;
}

async function sendPush(token, msg, baseUrl) {
  const accessToken = await getAccessToken();
  const res = await fetch(
    `https://fcm.googleapis.com/v1/projects/${SA.project_id}/messages:send`,
    {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: {
          token,
          // notification payload: Android/MIUI displays it immediately even
          // when the app process is killed; data carries id/text for the tap.
          notification: { title: 'رسالة جديدة', body: msg.text },
          data: { id: msg.id, text: msg.text, time: String(msg.time) },
          android: { priority: 'high', ttl: '3600s',
            notification: { channel_id: 'messages',
              ...(msg.image && baseUrl
                ? { image: `${baseUrl}/api/images/${msg.id}?t=${msg.imageToken}` } : {}) } },
        },
      }),
    });
  const json = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, json };
}

// ---------- Storage ----------
// With a service account: state lives in Firestore (Spark free tier), so history
// and device tokens survive free-host restarts/sleep. Without one: local file.
let db = { devices: [], messages: [] };
let storageMode = 'file';
const FS_BASE = SA &&
  `https://firestore.googleapis.com/v1/projects/${SA.project_id}/databases/(default)/documents/pushbridge_state`;

async function fsRequest(method, doc, body) {
  const token = await getAccessToken();
  const res = await fetch(`${FS_BASE}/${doc}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 404) return null;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`Firestore ${res.status}: ${JSON.stringify(json)}`);
  return json;
}

async function loadState() {
  if (SA) {
    try {
      const meta = await fsRequest('GET', 'meta');
      const chunks = meta ? parseInt(meta.fields?.chunks?.integerValue || '0', 10) : 0;
      let raw = '';
      for (let i = 0; i < chunks; i++) {
        const doc = await fsRequest('GET', `chunk_${i}`);
        raw += doc?.fields?.json?.stringValue || '';
      }
      if (raw) db = JSON.parse(raw);
      storageMode = 'firestore';
      console.log(`Storage: Firestore (${db.messages.length} messages, ${db.devices.length} devices)`);
      return;
    } catch (e) {
      console.error('Firestore unavailable, falling back to file:', e.message);
      console.error('Create a Firestore database (Native mode) in the Firebase console.');
    }
  }
  try { if (fs.existsSync(DATA_FILE)) db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch {}
  console.log('Storage: local file', DATA_FILE);
}

let saveQueue = Promise.resolve();
function save() {
  saveQueue = saveQueue.then(async () => {
    if (storageMode === 'firestore') {
      const raw = JSON.stringify(db);
      const parts = raw.match(/.{1,800000}/gs) || [''];
      for (let i = 0; i < parts.length; i++)
        await fsRequest('PATCH', `chunk_${i}?updateMask.fieldPaths=json`,
          { fields: { json: { stringValue: parts[i] } } });
      await fsRequest('PATCH', 'meta?updateMask.fieldPaths=chunks',
        { fields: { chunks: { integerValue: String(parts.length) } } });
    } else {
      fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
      const tmp = DATA_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
      fs.renameSync(tmp, DATA_FILE);
    }
  }).catch((e) => console.error('save error:', e.message));
  return saveQueue;
}


// ---------- Exchange rates (Yemen) + metals ----------
const DEFAULT_RATES = {
  updatedAt: Date.now(), source: 'أسعار استرشادية — تُحدَّث من لوحة التحكم',
  sanaa: { usdBuy: 530, usdSell: 533, sarBuy: 139.5, sarSell: 140.2 },
  aden:  { usdBuy: 1568, usdSell: 1579, sarBuy: 410, sarSell: 413 },
  metals: { goldOz: null, silverOz: null, copperLb: null, updatedAt: null },
};
function getRates() { return db.rates || (db.rates = structuredClone(DEFAULT_RATES)); }

async function refreshMetals() {
  const r = getRates();
  if (r.metals.updatedAt && Date.now() - r.metals.updatedAt < 10 * 60 * 1000) return r;
  const fetchPrice = async (sym) => {
    try {
      const res = await fetch(`https://api.gold-api.com/price/${sym}`);
      const j = await res.json();
      return typeof j.price === 'number' ? j.price : null;
    } catch { return null; }
  };
  const [gold, silver, copper] = await Promise.all(
    [fetchPrice('XAU'), fetchPrice('XAG'), fetchPrice('HG')]);
  if (gold) r.metals.goldOz = gold;
  if (silver) r.metals.silverOz = silver;
  if (copper) r.metals.copperLb = copper;
  if (gold || silver || copper) { r.metals.updatedAt = Date.now(); save(); }
  return r;
}

async function pushToDevices(text, baseUrl) {
  const msg = { id: crypto.randomUUID(), text, time: Date.now(), replies: [], push: 'pending' };
  db.messages.unshift(msg); save();
  if (!SA || !db.devices.length) { msg.push = SA ? 'no_device' : 'not_configured'; save(); return msg; }
  let delivered = 0;
  for (const token of [...db.devices]) {
    try { const r = await sendPush(token, msg, baseUrl); if (r.ok) delivered++; }
    catch (e) { console.error('push error', e.message); }
  }
  msg.push = delivered ? 'sent' : 'failed'; save();
  return msg;
}

function ratesText(r) {
  const m = r.metals;
  return `💱 أسعار الصرف\nصنعاء: دولار ${r.sanaa.usdBuy}/${r.sanaa.usdSell} · سعودي ${r.sanaa.sarBuy}/${r.sanaa.sarSell}` +
    `\nعدن: دولار ${r.aden.usdBuy}/${r.aden.usdSell} · سعودي ${r.aden.sarBuy}/${r.aden.sarSell}` +
    (m.goldOz ? `\n🥇 الذهب $${Math.round(m.goldOz)}/أونصة` : '') +
    (m.silverOz ? ` · الفضة $${m.silverOz.toFixed(2)}` : '') +
    (m.copperLb ? ` · النحاس $${m.copperLb.toFixed(2)}/رطل` : '');
}

// ---------- HTTP helpers ----------
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 4e6) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); } });
  });
}
const authorized = (req) => !ACCESS_KEY || req.headers['x-access-key'] === ACCESS_KEY;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, x-access-key',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' });
    return res.end();
  }

  if (p === '/' || p === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(path.join(PUBLIC_DIR, 'index.html')));
  }
  if (p === '/api/health')
    return sendJson(res, 200, { ok: true, firebase: !!SA, storage: storageMode, devices: db.devices.length });

  if (!p.startsWith('/api/')) return sendJson(res, 404, { error: 'not found' });

  const imgMatch = p.match(/^\/api\/images\/([^/]+)$/);
  if (imgMatch && req.method === 'GET') {
    const msg = db.messages.find((x) => x.id === imgMatch[1] && x.image);
    const ok = msg && (authorized(req) || url.searchParams.get('t') === msg.imageToken || (ACCESS_KEY && url.searchParams.get('key') === ACCESS_KEY));
    if (!ok) return sendJson(res, 404, { error: 'image not found' });
    const [, mime, b64] = msg.image.match(/^data:(image\/[a-z]+);base64,(.*)$/s);
    res.writeHead(200, { 'Content-Type': mime, 'Cache-Control': 'private, max-age=86400' });
    return res.end(Buffer.from(b64, 'base64'));
  }

  if (!authorized(req)) return sendJson(res, 401, { error: 'unauthorized' });

  if (p === '/api/rates' && req.method === 'GET') {
    const r = await refreshMetals();
    return sendJson(res, 200, { ok: true, rates: r });
  }
  if (p === '/api/rates' && req.method === 'POST') {
    const body = await readBody(req);
    const r = getRates();
    for (const city of ['sanaa', 'aden'])
      for (const k of ['usdBuy', 'usdSell', 'sarBuy', 'sarSell'])
        if (typeof body[city]?.[k] === 'number') r[city][k] = body[city][k];
    r.updatedAt = Date.now();
    await refreshMetals();
    save();
    const baseUrl = `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers.host}`;
    const msg = await pushToDevices(ratesText(r), baseUrl);
    return sendJson(res, 200, { ok: true, rates: r, push: msg.push });
  }

  // Register / refresh a phone's FCM token
  if (p === '/api/devices' && req.method === 'POST') {
    const { token } = await readBody(req);
    if (!token) return sendJson(res, 400, { error: 'token required' });
    if (!db.devices.includes(token)) { db.devices.push(token); save(); }
    return sendJson(res, 200, { ok: true, devices: db.devices.length });
  }

  // Send a message from the website -> push to phone(s)
  if (p === '/api/messages' && req.method === 'POST') {
    const { text, image } = await readBody(req);
    const hasImage = typeof image === 'string' &&
      /^data:image\/(jpeg|png|webp);base64,/.test(image) && image.length < 3000000;
    if ((!text || !String(text).trim()) && !hasImage)
      return sendJson(res, 400, { error: 'text or image required' });
    const msg = { id: crypto.randomUUID(),
      text: String(text || '').trim() || '📷 صورة',
      time: Date.now(), replies: [], push: 'pending',
      ...(hasImage ? { image, imageToken: crypto.randomUUID() } : {}) };
    db.messages.unshift(msg); save();

    if (!SA) msg.push = 'not_configured';
    else if (!db.devices.length) msg.push = 'no_device';
    else {
      let delivered = 0;
      for (const token of [...db.devices]) {
        try {
          const r = await sendPush(token, msg, `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers.host}`);
          if (r.ok) delivered++;
          else if (JSON.stringify(r.json).includes('UNREGISTERED') || r.status === 404)
            db.devices = db.devices.filter((t) => t !== token);
          else console.error('FCM error', r.status, JSON.stringify(r.json));
        } catch (e) { console.error('FCM send error:', e.message); }
      }
      msg.push = delivered ? 'sent' : 'failed';
    }
    save();
    return sendJson(res, 200, { ok: true, message: msg });
  }

  // History (website + app sync)
  if (p === '/api/messages' && req.method === 'GET')
    return sendJson(res, 200, { devices: db.devices.length, firebase: !!SA,
      messages: db.messages.map(({ image, imageToken, ...m }) =>
        ({ ...m, hasImage: !!image })) });

  // Reply from the app
  const m = p.match(/^\/api\/messages\/([^/]+)\/replies$/);
  if (m && req.method === 'POST') {
    const { text } = await readBody(req);
    const msg = db.messages.find((x) => x.id === m[1]);
    if (!msg) return sendJson(res, 404, { error: 'message not found' });
    if (!text || !String(text).trim()) return sendJson(res, 400, { error: 'text required' });
    const reply = { id: crypto.randomUUID(), text: String(text).trim(), time: Date.now() };
    msg.replies.push(reply); save();
    return sendJson(res, 200, { ok: true, reply });
  }

  return sendJson(res, 404, { error: 'not found' });
});

loadState().then(() => server.listen(PORT, () => {
  console.log(`PushBridge running on http://localhost:${PORT}`);
  console.log(SA ? `Firebase project: ${SA.project_id}` :
    'WARNING: no Firebase service account — messages stored, push disabled');
}));
