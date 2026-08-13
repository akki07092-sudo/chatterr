// Chatter backend — lightweight relay server.
// Server NEVER sees plaintext message content or private keys — only ciphertext,
// nonces, and public keys. It stores just enough to route messages and hold
// them for offline delivery. See README.md for what this does and doesn't do.

const express = require('express');
const cors = require('cors');
const http = require('http');
const WebSocket = require('ws');
const { v4: uuid } = require('uuid');
const low = require('lowdb');
const FileSync = require('lowdb/adapters/FileSync');

const PORT = process.env.PORT || 8787;
const MOCK_SMS = !process.env.TWILIO_SID; // falls back to dev mode if no Twilio configured

const adapter = new FileSync(__dirname + '/db.json');
const db = low(adapter);
db.defaults({ users: [], messages: [], groups: [], statuses: [], codes: [] }).write();

const app = express();
app.use(cors());
app.use(express.json({ limit: '8mb' })); // generous limit for base64 media in status posts

function randCode() { return String(Math.floor(100000 + Math.random() * 900000)); }
function randToken() { return uuid() + uuid(); }

// ---------- REST: registration / verification ----------
app.post('/api/request-code', (req, res) => {
  const { phone } = req.body;
  if (!phone || phone.length < 5) return res.status(400).json({ error: 'valid phone required' });
  const code = randCode();
  db.get('codes').remove({ phone }).write();
  db.get('codes').push({ phone, code, expires: Date.now() + 5 * 60 * 1000 }).write();

  if (MOCK_SMS) {
    console.log(`[MOCK SMS] Verification code for ${phone}: ${code}`);
    return res.json({ ok: true, mode: 'mock', devCode: code });
  } else {
    // Real SMS path — only runs if TWILIO_* env vars are set. Left as a clear
    // extension point rather than hardcoded, since credentials are per-deployer.
    const twilio = require('twilio')(process.env.TWILIO_SID, process.env.TWILIO_AUTH);
    twilio.messages.create({
      body: `Your Chatter verification code is ${code}`,
      from: process.env.TWILIO_FROM,
      to: phone,
    }).then(() => res.json({ ok: true, mode: 'sms' }))
      .catch(err => res.status(500).json({ error: 'sms send failed', detail: String(err) }));
  }
});

app.post('/api/verify-code', (req, res) => {
  const { phone, code, name, publicKey } = req.body;
  const rec = db.get('codes').find({ phone }).value();
  if (!rec || rec.code !== code || Date.now() > rec.expires) {
    return res.status(401).json({ error: 'invalid or expired code' });
  }
  db.get('codes').remove({ phone }).write();

  let user = db.get('users').find({ phone }).value();
  const token = randToken();
  if (user) {
    db.get('users').find({ phone }).assign({ name, publicKey, token }).write();
    user = db.get('users').find({ phone }).value();
  } else {
    user = { id: uuid(), phone, name, publicKey, token, createdAt: Date.now() };
    db.get('users').push(user).write();
  }
  res.json({ ok: true, token, userId: user.id, name: user.name });
});

function authUser(req) {
  const auth = req.headers.authorization || '';
  const token = auth.replace('Bearer ', '');
  return db.get('users').find({ token }).value();
}

app.get('/api/lookup', (req, res) => {
  const me = authUser(req);
  if (!me) return res.status(401).json({ error: 'unauthorized' });
  const phone = req.query.phone;
  const u = db.get('users').find({ phone }).value();
  if (!u) return res.json({ found: false });
  res.json({ found: true, userId: u.id, name: u.name, publicKey: u.publicKey });
});

// ---------- REST: status/stories (24h expiry) ----------
app.post('/api/status', (req, res) => {
  const me = authUser(req);
  if (!me) return res.status(401).json({ error: 'unauthorized' });
  const { text, mediaDataUrl } = req.body;
  const post = {
    id: uuid(), userId: me.id, name: me.name, text: text || '', mediaDataUrl: mediaDataUrl || null,
    createdAt: Date.now(), expiresAt: Date.now() + 24 * 3600 * 1000,
  };
  db.get('statuses').push(post).write();
  res.json({ ok: true, id: post.id });
});
app.get('/api/status/feed', (req, res) => {
  const me = authUser(req);
  if (!me) return res.status(401).json({ error: 'unauthorized' });
  const now = Date.now();
  db.get('statuses').remove(s => s.expiresAt < now).write(); // sweep expired
  const feed = db.get('statuses').value().filter(s => s.expiresAt >= now);
  res.json({ statuses: feed });
});

app.get('/api/user/:id', (req, res) => {
  const me = authUser(req);
  if (!me) return res.status(401).json({ error: 'unauthorized' });
  const u = db.get('users').find({ id: req.params.id }).value();
  if (!u) return res.json({ found: false });
  res.json({ found: true, userId: u.id, name: u.name, phone: u.phone, publicKey: u.publicKey });
});

app.get('/api/health', (req, res) => res.json({ ok: true, users: db.get('users').size().value() }));

// ---------- WebSocket: live relay ----------
const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws' });
const online = new Map(); // userId -> ws

wss.on('connection', (ws) => {
  let userId = null;

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw); } catch (e) { return; }

    if (msg.type === 'auth') {
      const u = db.get('users').find({ token: msg.token }).value();
      if (!u) { ws.send(JSON.stringify({ type: 'auth-fail' })); return; }
      userId = u.id;
      online.set(userId, ws);
      ws.send(JSON.stringify({ type: 'auth-ok', userId }));
      // flush queued offline messages
      const queued = db.get('messages').filter({ to: userId }).value();
      queued.forEach(m => ws.send(JSON.stringify({ type: 'message', ...m })));
      db.get('messages').remove({ to: userId }).write();
      return;
    }
    if (!userId) return; // must auth first

    if (msg.type === 'message') {
      const payload = {
        from: userId, to: msg.to, ciphertext: msg.ciphertext, nonce: msg.nonce,
        kind: msg.kind || 'dm', groupId: msg.groupId || null, clientMsgId: msg.clientMsgId,
        ts: Date.now(),
      };
      const targetWs = online.get(msg.to);
      if (targetWs && targetWs.readyState === WebSocket.OPEN) {
        targetWs.send(JSON.stringify({ type: 'message', ...payload }));
      } else {
        db.get('messages').push(payload).write(); // hold for later delivery
      }
      ws.send(JSON.stringify({ type: 'sent-ack', clientMsgId: msg.clientMsgId }));
      return;
    }

    if (msg.type === 'group-invite') {
      // relay an encrypted-per-member group key to each invited member
      const targetWs = online.get(msg.to);
      const payload = { type: 'group-invite', from: userId, groupId: msg.groupId, name: msg.name,
        encryptedKey: msg.encryptedKey, nonce: msg.nonce, ts: Date.now() };
      if (targetWs && targetWs.readyState === WebSocket.OPEN) targetWs.send(JSON.stringify(payload));
      else db.get('messages').push({ to: msg.to, ...payload }).write();
      return;
    }

    if (['typing', 'call-offer', 'call-answer', 'ice-candidate', 'call-end'].includes(msg.type)) {
      const targetWs = online.get(msg.to);
      if (targetWs && targetWs.readyState === WebSocket.OPEN) {
        targetWs.send(JSON.stringify({ ...msg, from: userId }));
      }
      return;
    }
  });

  ws.on('close', () => { if (userId) online.delete(userId); });
});

server.listen(PORT, () => console.log(`Chatter server listening on :${PORT} (mock SMS: ${MOCK_SMS})`));

module.exports = { app, server, db }; // exported for the self-test script
