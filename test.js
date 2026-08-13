const WebSocket = require('ws');
const nacl = require('tweetnacl');
const naclutil = require('tweetnacl-util');

const BASE = 'http://localhost:8787';
let failures = 0;
function assert(cond, label) {
  if (cond) console.log('  PASS -', label);
  else { console.log('  FAIL -', label); failures++; }
}

async function registerUser(phone, name) {
  const kp = nacl.box.keyPair();
  const publicKey = naclutil.encodeBase64(kp.publicKey);
  const r1 = await fetch(`${BASE}/api/request-code`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ phone })
  }).then(r => r.json());
  const code = r1.devCode;
  const r2 = await fetch(`${BASE}/api/verify-code`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ phone, code, name, publicKey })
  }).then(r => r.json());
  return { phone, name, kp, publicKey, token: r2.token, userId: r2.userId };
}

function connectWs(token) {
  return new Promise((resolve) => {
    const ws = new WebSocket('ws://localhost:8787/ws');
    ws.on('open', () => ws.send(JSON.stringify({ type: 'auth', token })));
    const handlers = [];
    ws.on('message', (raw) => {
      const msg = JSON.parse(raw);
      if (msg.type === 'auth-ok') resolve({ ws, onMessage: (fn) => handlers.push(fn) });
      handlers.forEach(fn => fn(msg));
    });
  });
}

(async () => {
  console.log('--- Registration + key exchange ---');
  const alice = await registerUser('+15550001111', 'Alice');
  const bob = await registerUser('+15550002222', 'Bob');
  assert(alice.token && alice.userId, 'Alice registered with token+userId');
  assert(bob.token && bob.userId, 'Bob registered with token+userId');

  const lookup = await fetch(`${BASE}/api/lookup?phone=${encodeURIComponent(bob.phone)}`, {
    headers: { Authorization: `Bearer ${alice.token}` }
  }).then(r => r.json());
  assert(lookup.found && lookup.publicKey === bob.publicKey, 'Alice can look up Bob\'s public key by phone');

  console.log('--- Live encrypted message round-trip ---');
  const aliceConn = await connectWs(alice.token);
  const bobConn = await connectWs(bob.token);

  const received = new Promise((resolve) => {
    bobConn.onMessage((msg) => { if (msg.type === 'message') resolve(msg); });
  });

  const plaintext = 'Hello Bob, this is a real end-to-end encrypted test message!';
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const bobPubKey = naclutil.decodeBase64(lookup.publicKey);
  const cipherBytes = nacl.box(naclutil.decodeUTF8(plaintext), nonce, bobPubKey, alice.kp.secretKey);
  aliceConn.ws.send(JSON.stringify({
    type: 'message', to: bob.userId, kind: 'dm',
    ciphertext: naclutil.encodeBase64(cipherBytes), nonce: naclutil.encodeBase64(nonce),
    clientMsgId: 'test-1'
  }));

  const relayed = await received;
  const alicePubKeyBytes = naclutil.decodeBase64(alice.publicKey);
  const decrypted = nacl.box.open(
    naclutil.decodeBase64(relayed.ciphertext), naclutil.decodeBase64(relayed.nonce),
    alicePubKeyBytes, bob.kp.secretKey
  );
  const decryptedText = decrypted ? naclutil.encodeUTF8(decrypted) : null;
  assert(decryptedText === plaintext, 'Bob decrypts Alice\'s message and it matches exactly');
  assert(relayed.from === alice.userId, 'Relayed message correctly tagged with sender id');

  console.log('--- Tamper check: server cannot read plaintext ---');
  assert(!relayed.ciphertext.includes('Hello') && !JSON.stringify(relayed).includes('Hello'),
    'Ciphertext on the wire contains no readable plaintext fragment');

  console.log('--- Offline delivery queue ---');
  bobConn.ws.close();
  await new Promise(r => setTimeout(r, 300));
  const nonce2 = nacl.randomBytes(nacl.box.nonceLength);
  const plaintext2 = 'Message sent while Bob was offline';
  const cipher2 = nacl.box(naclutil.decodeUTF8(plaintext2), nonce2, bobPubKey, alice.kp.secretKey);
  aliceConn.ws.send(JSON.stringify({
    type: 'message', to: bob.userId, kind: 'dm',
    ciphertext: naclutil.encodeBase64(cipher2), nonce: naclutil.encodeBase64(nonce2),
    clientMsgId: 'test-2'
  }));
  await new Promise(r => setTimeout(r, 300));
  const bobReconnect = await connectWs(bob.token);
  const queuedMsg = await new Promise((resolve) => {
    bobReconnect.onMessage((msg) => { if (msg.type === 'message') resolve(msg); });
    setTimeout(() => resolve(null), 2000);
  });
  assert(queuedMsg !== null, 'Bob receives the queued message on reconnect');
  if (queuedMsg) {
    const dec2 = nacl.box.open(naclutil.decodeBase64(queuedMsg.ciphertext), naclutil.decodeBase64(queuedMsg.nonce), alicePubKeyBytes, bob.kp.secretKey);
    assert(naclutil.encodeUTF8(dec2) === plaintext2, 'Offline-queued message decrypts correctly after reconnect');
  }

  console.log('--- Status/story post + feed ---');
  await fetch(`${BASE}/api/status`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${alice.token}` },
    body: JSON.stringify({ text: 'Test status from Alice' })
  });
  const feed = await fetch(`${BASE}/api/status/feed`, { headers: { Authorization: `Bearer ${bob.token}` } }).then(r => r.json());
  assert(feed.statuses.some(s => s.text === 'Test status from Alice'), 'Bob sees Alice\'s status in the feed');

  console.log('--- Health check ---');
  const health = await fetch(`${BASE}/api/health`).then(r => r.json());
  assert(health.ok === true && health.users >= 2, 'Health endpoint reports server up with registered users');

  console.log('\n' + (failures === 0 ? `ALL TESTS PASSED` : `${failures} TEST(S) FAILED`));
  process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.error('TEST SCRIPT CRASHED:', e); process.exit(1); });
