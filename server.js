// CV Tailor Pro: login + secure AI proxy. No external dependencies (Node 18+).
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { ANTHROPIC_API_KEY: KEY, SESSION_SECRET: SECRET, PORT = 3000, DATA_DIR = path.join(__dirname, 'data'), ALLOW_SIGNUP = 'true', DAILY_LIMIT = '40' } = process.env;
if (!KEY || !SECRET || SECRET.length < 32) { console.error('Set ANTHROPIC_API_KEY and SESSION_SECRET (32+ characters).'); process.exit(1); }
const PROD = process.env.NODE_ENV === 'production';
const MODELS = { quick: 'claude-haiku-5-5', default: 'claude-sonnet-5-5', complex: 'claude-sonnet-5-5' };

fs.mkdirSync(DATA_DIR, { recursive: true });
const DB = path.join(DATA_DIR, 'users.json');
let users = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, 'utf8')) : {};
const save = () => { fs.writeFileSync(DB + '.tmp', JSON.stringify(users)); fs.renameSync(DB + '.tmp', DB); };

const scrypt = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const sign = v => crypto.createHmac('sha256', SECRET).update(v).digest('base64url');
const makeTok = email => { const p = Buffer.from(JSON.stringify({ e: email, x: Date.now() + 7 * 864e5 })).toString('base64url'); return p + '.' + sign(p); };
function userOf(req) {
  const m = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie || ''); if (!m) return null;
  const [p, s] = m[1].split('.'); if (!p || !s || !same(sign(p), s)) return null;
  try { const o = JSON.parse(Buffer.from(p, 'base64url')); return o.x > Date.now() && users[o.e] ? o.e : null; } catch { return null; }
}
const cookie = (v, age) => `sid=${v}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${age}${PROD ? '; Secure' : ''}`;
const ipOf = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

const buckets = new Map();
function limited(key, max, windowMs) { const n = Date.now(), a = (buckets.get(key) || []).filter(t => n - t < windowMs); a.push(n); buckets.set(key, a); return a.length > max; }

const send = (res, code, obj, headers = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...headers }); res.end(JSON.stringify(obj)); };
const readBody = req => new Promise((ok, no) => {
  if (!String(req.headers['content-type'] || '').startsWith('application/json')) return no(new Error('type'));
  let b = ''; req.on('data', c => { b += c; if (b.length > 300000) { req.destroy(); no(new Error('size')); } });
  req.on('end', () => { try { ok(JSON.parse(b)); } catch (e) { no(e); } });
});

http.createServer(async (req, res) => {
  const url = req.url.split('?')[0];
  res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Frame-Options', 'DENY'); res.setHeader('Referrer-Policy', 'no-referrer');
  try {
    if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    if (req.method === 'GET' && url === '/api/me') { const e = userOf(req); return e ? send(res, 200, { email: e }) : send(res, 401, { error: 'Not signed in' }); }
    if (req.method === 'POST' && url === '/api/logout') return send(res, 200, { ok: 1 }, { 'Set-Cookie': cookie('', 0) });

    if (req.method === 'POST' && (url === '/api/register' || url === '/api/login')) {
      if (limited('auth:' + ipOf(req), 10, 15 * 6e4)) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
      const b = await readBody(req), email = String(b.email || '').trim().toLowerCase(), pw = String(b.password || '');
      if (url === '/api/register') {
        if (ALLOW_SIGNUP !== 'true') return send(res, 403, { error: 'Registration is closed.' });
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) return send(res, 400, { error: 'Enter a valid email.' });
        if (pw.length < 8 || pw.length > 200) return send(res, 400, { error: 'Password must be at least 8 characters.' });
        if (users[email]) return send(res, 409, { error: 'This email is already registered.' });
        const salt = crypto.randomBytes(16).toString('hex'); users[email] = { salt, h: scrypt(pw, salt), created: Date.now() }; save();
      } else {
        const u = users[email];
        if (!u || !same(scrypt(pw, u.salt), u.h)) return send(res, 401, { error: 'Incorrect email or password.' });
      }
      return send(res, 200, { email }, { 'Set-Cookie': cookie(makeTok(email), 7 * 86400) });
    }

    if (req.method === 'POST' && url === '/api/ai') {
      const email = userOf(req); if (!email) return send(res, 401, { error: 'Sign in required' });
      if (limited('ai:' + email, +DAILY_LIMIT, 864e5)) return send(res, 429, { error: 'Daily limit reached' });
      const { prompt, tier } = await readBody(req);
      const r = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': KEY, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify({ model: MODELS[tier] || MODELS.default, max_tokens: 4000, messages: [{ role: 'user', content: String(prompt) }] })
      });
      const j = await r.json(); if (!r.ok) return send(res, 502, { error: 'AI error' });
      const t = j.content.filter(c => c.type === 'text').map(c => c.text).join('');
      return send(res, 200, JSON.parse(t.slice(t.indexOf('{'), t.lastIndexOf('}') + 1)));
    }
    res.writeHead(404); res.end();
  } catch (e) { send(res, 400, { error: 'Bad request' }); }
}).listen(PORT, () => console.log('Running on port ' + PORT));
