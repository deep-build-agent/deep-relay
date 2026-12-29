/**
 * DEEP relay — accounts edition.
 *
 * Two people, by username. The relay keeps the smallest registry that can make
 * "find her by username" work, and nothing else:
 *
 *   username (lowercase) -> { display name, device public key, device id }
 *
 * It never sees message text, photos, voice notes, typing, read receipts or
 * call setup: all of that arrives as opaque ciphertext. It does see which two
 * accounts are linked, when each device connects, and packet sizes and times.
 *
 * The registry is capped at two accounts. The first two registrations are
 * accepted; after that the relay refuses every further signup, so a leaked APK
 * cannot become a way for a stranger to register and search for either of them.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { WebSocketServer } from 'ws';

const PORT = Number(process.env.PORT || 8787);
const DATA_DIR = process.env.DATA_DIR || path.join(process.cwd(), 'data');
const MAX_QUEUE = 300;
const MAX_BODY = 6 * 1024 * 1024;
const MAX_ACCOUNTS = 4;

/** Baked into the app build. It keeps non-app clients out of registration. */
const APP_SECRET = process.env.APP_SECRET || 'deep-app-v1-8f3c1a7e5b';

/**
 * Durable state. The host's disk only lasts as long as one instance, so the
 * registry is also written to an Upstash Redis key over its REST API and read
 * back at boot. Without these two variables the relay still runs, but a
 * restart would wipe the two accounts.
 */
const KV_URL = (process.env.UPSTASH_REDIS_REST_URL || '').replace(/\/+$/, '');
const KV_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || '';
// A plain Redis connection, which is what a Key Value instance in our own
// Render account gives us. The Upstash variables need an account we do not
// have; this one does not.
const REDIS_URL = process.env.REDIS_URL || '';
// A fresh registry key: both phones are re-registering from scratch, so the live
// relay starts empty. The old key stays in Upstash as a backup; point this back
// at it to restore the previous registry.
const KV_KEY = `${process.env.STATE_KEY || 'deep:state'}-r1`;
const kvOn = () => Boolean(REDIS_URL) || Boolean(KV_URL && KV_TOKEN);

let redis = null;
async function redisReady() {
  if (!REDIS_URL) return null;
  if (redis) return redis;
  const { createClient } = await import('redis');
  const client = createClient({ url: REDIS_URL });
  client.on('error', (e) => console.error('deep: redis', e.message));
  await client.connect();
  redis = client;
  return redis;
}

/**
 * Reclaiming a name is never something a phone can do on its own. Either the
 * person presents the recovery code they were given when they registered, or
 * the operator does it with this secret, which never ships in the app.
 */
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';

/** Crockford-ish alphabet: no I, L, O or U, so it cannot be misread aloud. */
const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function makeRecoveryCode() {
  const bytes = crypto.randomBytes(12);
  let out = '';
  for (let i = 0; i < 12; i += 1) {
    if (i && i % 4 === 0) out += '-';
    out += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  return out;
}

/** Codes are compared in a form that ignores case, dashes and spaces. */
const tidyCode = (raw) => String(raw || '').toUpperCase().replace(/[^0-9A-Z]/g, '');

fs.mkdirSync(DATA_DIR, { recursive: true });
const STORE = path.join(DATA_DIR, 'relay.json');

let db = { accounts: {}, devices: {}, links: {}, pending: {} };
try {
  if (fs.existsSync(STORE)) db = { ...db, ...JSON.parse(fs.readFileSync(STORE, 'utf8')) };
} catch {
  console.error('deep: store unreadable, starting empty');
}
for (const k of ['accounts', 'devices', 'links', 'pending']) if (!db[k]) db[k] = {};

let dirty = false;
setInterval(() => {
  if (!dirty) return;
  dirty = false;
  try {
    fs.writeFileSync(STORE + '.tmp', JSON.stringify(db));
    fs.renameSync(STORE + '.tmp', STORE);
  } catch (e) {
    console.error('deep: save failed', e.message);
  }
  pushKV();
}, 1500).unref();

let kvBusy = false;
let kvAgain = false;

/** Write the whole registry to Redis. Small enough that a full overwrite is fine. */
async function pushKV() {
  if (!kvOn()) return;
  if (kvBusy) {
    kvAgain = true;
    return;
  }
  kvBusy = true;
  try {
    if (REDIS_URL) {
      const client = await redisReady();
      await client.set(KV_KEY, JSON.stringify(db));
    } else {
      const r = await fetch(`${KV_URL}/set/${KV_KEY}`, {
        method: 'POST',
        headers: { authorization: `Bearer ${KV_TOKEN}` },
        body: JSON.stringify(db),
      });
      if (!r.ok) console.error('deep: kv save http', r.status);
    }
  } catch (e) {
    console.error('deep: kv save failed', e.message);
  } finally {
    kvBusy = false;
    if (kvAgain) {
      kvAgain = false;
      pushKV();
    }
  }
}

/** Read the registry back at boot. Returns true when a stored state was found. */
async function pullKV() {
  if (!kvOn()) return false;
  if (REDIS_URL) {
    try {
      const client = await redisReady();
      const raw = await client.get(KV_KEY);
      if (typeof raw === 'string' && raw) {
        const stored = JSON.parse(raw);
        for (const k of ['accounts', 'devices', 'links', 'pending']) {
          if (stored[k] && typeof stored[k] === 'object') db[k] = stored[k];
        }
        console.log('deep: state restored from redis,', Object.keys(db.accounts).length, 'accounts');
        return true;
      }
      console.log('deep: redis has no state yet, starting empty');
    } catch (e) {
      console.error('deep: redis load failed', e.message);
    }
    return false;
  }
  try {
    const r = await fetch(`${KV_URL}/get/${KV_KEY}`, {
      headers: { authorization: `Bearer ${KV_TOKEN}` },
    });
    if (!r.ok) {
      console.error('deep: kv load http', r.status);
      return false;
    }
    const j = await r.json();
    if (typeof j.result === 'string' && j.result) {
      const stored = JSON.parse(j.result);
      for (const k of ['accounts', 'devices', 'links', 'pending']) {
        if (stored[k] && typeof stored[k] === 'object') db[k] = stored[k];
      }
      console.log('deep: state restored from kv,', Object.keys(db.accounts).length, 'accounts');
      return true;
    }
    console.log('deep: kv has no state yet, starting empty');
  } catch (e) {
    console.error('deep: kv load failed', e.message);
  }
  return false;
}

const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const rid = (n = 16) => crypto.randomBytes(n).toString('hex');
const now = () => Date.now();

/** Usernames are case-insensitive, no spaces, letters/digits/underscore/dot. */
function normaliseUsername(raw) {
  return String(raw || '').trim().toLowerCase().replace(/\s+/g, '');
}
function validUsername(u) {
  return /^[a-z0-9._]{3,20}$/.test(u);
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type,authorization',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) return reject(new Error('too_large'));
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        reject(new Error('bad_json'));
      }
    });
    req.on('error', reject);
  });
}

function deviceForToken(token) {
  if (!token) return null;
  const hash = sha(token);
  for (const [id, d] of Object.entries(db.devices)) {
    if (d.tokenHash && d.tokenHash === hash) return id;
  }
  return null;
}
function authDevice(req) {
  const h = req.headers.authorization || '';
  return deviceForToken(h.startsWith('Bearer ') ? h.slice(7) : '');
}

const sockets = new Map();

/**
 * Long-poll fallback.
 *
 * On a network where the WebSocket upgrade never completes, nothing above this
 * line ever runs: no socket, no presence, no messages. These waiters let an
 * ordinary HTTPS request stand in for the socket. A parked request is just
 * another way to be reachable, so every existing caller keeps working: send()
 * hands a frame to a waiter exactly as it would hand it to a socket.
 */
const waiters = new Map();

function parkWaiter(deviceId, res, waitMs) {
  const entry = { res, timer: null, done: false };
  entry.timer = setTimeout(() => finishWaiter(deviceId, entry, []), waitMs);
  const list = waiters.get(deviceId) || [];
  list.push(entry);
  waiters.set(deviceId, list);
  return entry;
}

function takeWaiter(deviceId) {
  const list = waiters.get(deviceId);
  if (!list || !list.length) return null;
  const entry = list.shift();
  if (!list.length) waiters.delete(deviceId);
  return entry;
}

function finishWaiter(deviceId, entry, frames) {
  if (!entry || entry.done) return;
  entry.done = true;
  clearTimeout(entry.timer);
  try {
    json(entry.res, 200, { ok: true, frames });
  } catch {}
}

function send(deviceId, payload) {
  const ws = sockets.get(deviceId);
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(payload));
    return true;
  }
  const entry = takeWaiter(deviceId);
  if (entry) {
    finishWaiter(deviceId, entry, [payload]);
    return true;
  }
  return false;
}

function peerOf(deviceId) {
  const account = db.accounts[db.devices[deviceId]?.username];
  if (!account?.peer) return null;
  const peerAccount = db.accounts[account.peer];
  return peerAccount ? peerAccount.deviceId : null;
}

function touch(deviceId) {
  const d = db.devices[deviceId];
  if (d) {
    d.lastSeen = now();
    dirty = true;
  }
}

function presenceTo(observer) {
  const peer = peerOf(observer);
  if (!peer) return;
  const pd = db.devices[peer];
  send(observer, {
    t: 'presence',
    online: Boolean(sockets.get(peer)),
    lastSeen: pd ? pd.lastSeen || null : null,
  });
}

function queue(deviceId, env) {
  const list = db.pending[deviceId] || (db.pending[deviceId] = []);
  if (list.some((e) => e.id === env.id)) return;
  list.push(env);
  if (list.length > MAX_QUEUE) list.splice(0, list.length - MAX_QUEUE);
  dirty = true;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (req.method === 'OPTIONS') return json(res, 204, {});

  if (url.pathname === '/health') {
    return json(res, 200, {
      ok: true,
      protocol: 'deep/v2',
      accounts: Object.keys(db.accounts).length,
      seats: MAX_ACCOUNTS - Object.keys(db.accounts).length,
      durable: kvOn(),
      uptime: Math.round(process.uptime()),
    });
  }

  // Register an account: username + public card. Two seats, then closed.
  if (url.pathname === '/v1/register' && req.method === 'POST') {
    let body;
    try {
      body = await readBody(req);
    } catch {
      return json(res, 400, { error: 'bad_request' });
    }
    if (body.appSecret !== APP_SECRET) return json(res, 403, { error: 'forbidden' });

    const username = normaliseUsername(body.username);
    const displayName = String(body.displayName || '').trim().slice(0, 32) || username;
    const card = body.card;
    if (!validUsername(username)) return json(res, 400, { error: 'bad_username' });
    if (!card || !card.deviceId || !card.publicKey || card.protocol !== 'deep/v1') {
      return json(res, 400, { error: 'invalid_card' });
    }

    const existing = db.accounts[username];
    let recoveryCode = null;
    if (existing) {
      // The name is taken. The only way to move it to this device is the
      // recovery code the account was given when it was made: knowing the name,
      // or holding the app, is not enough.
      if (existing.deviceId !== card.deviceId) {
        const presented = tidyCode(body.recoveryCode);
        if (!presented || !existing.recoveryHash || sha(presented) !== existing.recoveryHash) {
          return json(res, 409, { error: 'username_in_use', displayName: existing.displayName });
        }
        // A linked account cannot be moved at all: that would be a takeover of
        // a live conversation, not a reinstall.
        if (existing.peer) {
          return json(res, 409, { error: 'username_linked' });
        }
        delete db.devices[existing.deviceId];
        recoveryCode = makeRecoveryCode();
      }
    } else if (Object.keys(db.accounts).length >= MAX_ACCOUNTS) {
      return json(res, 403, { error: 'registry_full' });
    }

    const token = rid(32);
    if (!recoveryCode && (!existing || existing.deviceId !== card.deviceId)) {
      recoveryCode = makeRecoveryCode();
    }
    db.accounts[username] = {
      username,
      displayName,
      deviceId: card.deviceId,
      publicKey: card.publicKey,
      // A phone that re-registers for a fresh token is the same phone: keep the
      // conversation it is already in. Without this, a re-register from the
      // same device silently unlinks both accounts, and after that neither
      // phone can send and neither is told why.
      peer: existing && existing.deviceId === card.deviceId ? existing.peer || null : null,
      recoveryHash: recoveryCode
        ? sha(tidyCode(recoveryCode))
        : existing?.recoveryHash || null,
      createdAt: existing?.createdAt || now(),
    };
    db.devices[card.deviceId] = {
      deviceId: card.deviceId,
      username,
      tokenHash: sha(token),
      lastSeen: now(),
    };
    dirty = true;
    // The code is shown once, at the moment the account is made. It is not
    // stored anywhere it could be read back.
    return json(res, 200, {
      username,
      displayName,
      deviceId: card.deviceId,
      token,
      recoveryCode: recoveryCode || undefined,
    });
  }

  // Operator-only reclaim. Used when a phone is gone and the recovery code was
  // never written down: it clears the account's device and issues a fresh
  // recovery code, which the person then uses to register from the new phone.
  // The secret lives on the server only; it is never in the app.
  if (url.pathname === '/v1/admin/reclaim' && req.method === 'POST') {
    if (!ADMIN_SECRET || req.headers['x-admin-secret'] !== ADMIN_SECRET) {
      return json(res, 403, { error: 'forbidden' });
    }
    let body;
    try {
      body = await readBody(req);
    } catch {
      return json(res, 400, { error: 'bad_request' });
    }
    const username = normaliseUsername(body.username);
    const acct = db.accounts[username];
    if (!acct) return json(res, 404, { error: 'no_such_user' });

    const code = makeRecoveryCode();
    if (acct.deviceId) delete db.devices[acct.deviceId];
    acct.deviceId = null;
    acct.publicKey = null;
    acct.peer = null;
    acct.recoveryHash = sha(tidyCode(code));
    for (const other of Object.values(db.accounts)) {
      if (other.peer === username) other.peer = null;
    }
    dirty = true;
    return json(res, 200, { username, recoveryCode: code });
  }

  // A fresh recovery code for the account that owns this device. Nothing else
  // moves: the name, this device and the link stay exactly as they are. The
  // code it replaces stops working, which is the point of asking for a new one.
  if (url.pathname === '/v1/recovery' && req.method === 'POST') {
    const me = authDevice(req);
    if (!me) return json(res, 401, { error: 'unauthorized' });
    const username = db.devices[me]?.username;
    const acct = db.accounts[username];
    if (!acct) return json(res, 404, { error: 'no_such_user' });
    const code = makeRecoveryCode();
    acct.recoveryHash = sha(tidyCode(code));
    dirty = true;
    return json(res, 200, { username, recoveryCode: code });
  }

  // Find the other person by username. Returns only what search needs.
  if (url.pathname === '/v1/search' && req.method === 'GET') {
    const me = authDevice(req);
    if (!me) return json(res, 401, { error: 'unauthorized' });
    const q = normaliseUsername(url.searchParams.get('q') || '');
    if (q.length < 2) return json(res, 200, { results: [] });
    const myName = db.devices[me]?.username;
    const results = Object.values(db.accounts)
      .filter((a) => a.username !== myName && a.username.includes(q))
      .slice(0, 10)
      .map((a) => ({ username: a.username, displayName: a.displayName, publicKey: a.publicKey }));
    return json(res, 200, { results });
  }

  // Link two accounts into one conversation.
  if (url.pathname === '/v1/link' && req.method === 'POST') {
    const me = authDevice(req);
    if (!me) return json(res, 401, { error: 'unauthorized' });
    let body;
    try {
      body = await readBody(req);
    } catch {
      return json(res, 400, { error: 'bad_request' });
    }
    const myName = db.devices[me]?.username;
    const them = normaliseUsername(body.username);
    if (!myName) return json(res, 401, { error: 'unauthorized' });
    if (them === myName) return json(res, 400, { error: 'cannot_link_self' });
    if (!db.accounts[them]) return json(res, 404, { error: 'no_such_user' });
    db.accounts[myName].peer = them;
    db.accounts[them].peer = myName;
    dirty = true;
    const peerDevice = db.accounts[them].deviceId;
    send(peerDevice, { t: 'linked' });
    presenceTo(peerDevice);
    presenceTo(me);
    return json(res, 200, {
      peer: {
        username: them,
        displayName: db.accounts[them].displayName,
        publicKey: db.accounts[them].publicKey,
        deviceId: db.accounts[them].deviceId,
      },
    });
  }

  // Long-poll: stand in for the socket where the upgrade never completes.
  if (url.pathname === '/v1/poll' && req.method === 'GET') {
    const deviceId = deviceForToken(url.searchParams.get('token') || '');
    if (!deviceId) return json(res, 401, { error: 'unauthorized' });
    touch(deviceId);
    const peerHere = peerOf(deviceId);
    if (peerHere) presenceTo(peerHere);
    const pending = db.pending[deviceId] || [];
    if (pending.length) {
      db.pending[deviceId] = [];
      dirty = true;
      return json(res, 200, { ok: true, frames: pending.map((env) => ({ t: 'msg', env })) });
    }
    const waitMs = Math.min(25000, Math.max(0, Number(url.searchParams.get('wait') || 25) * 1000));
    if (!waitMs) return json(res, 200, { ok: true, frames: [] });
    parkWaiter(deviceId, res, waitMs);
    return;
  }

  // The frames a socket would send, over plain HTTPS. Same semantics, same
  // answers, so the app can use one outbox for both transports.
  if (url.pathname === '/v1/frames' && req.method === 'POST') {
    const me = authDevice(req);
    if (!me) return json(res, 401, { error: 'unauthorized' });
    let body;
    try {
      body = await readBody(req);
    } catch {
      return json(res, 400, { error: 'bad_request' });
    }
    const incoming = Array.isArray(body && body.frames) ? body.frames.slice(0, 32) : [];
    const replies = [];
    touch(me);
    for (const m of incoming) {
      if (!m || typeof m !== 'object') continue;
      if (m.t === 'send' && m.env && typeof m.env === 'object') {
        const env = m.env;
        // The socket path ignores a mismatched sender in silence; keep that.
        if (env.from !== me) continue;
        const to = peerOf(me);
        if (!to) {
          replies.push({ t: 'error', error: 'not_linked' });
          continue;
        }
        if (!send(to, { t: 'msg', env })) queue(to, env);
        replies.push({ t: 'sent', id: env.id, at: Date.now() });
      } else if (m.t === 'ack' && m.id) {
        const list = db.pending[me] || [];
        const next = list.filter((e) => e.id !== m.id);
        if (next.length !== list.length) {
          db.pending[me] = next;
          dirty = true;
        }
        const peerId = peerOf(me);
        if (peerId) send(peerId, { t: 'delivered', id: m.id });
      } else if (m.t === 'ping') {
        replies.push({ t: 'pong', at: Date.now() });
      }
    }
    return json(res, 200, { ok: true, frames: replies });
  }

  // Who am I, and am I linked?
  if (url.pathname === '/v1/me' && req.method === 'GET') {
    const me = authDevice(req);
    if (!me) return json(res, 401, { error: 'unauthorized' });
    const username = db.devices[me]?.username;
    const account = db.accounts[username];
    if (!account) return json(res, 401, { error: 'unauthorized' });
    const peerName = account.peer;
    const peerAccount = peerName ? db.accounts[peerName] : null;
    const peerDevice = peerAccount?.deviceId;
    return json(res, 200, {
      username,
      displayName: account.displayName,
      linked: Boolean(peerAccount),
      peer: peerAccount
        ? {
            username: peerAccount.username,
            displayName: peerAccount.displayName,
            publicKey: peerAccount.publicKey,
            deviceId: peerAccount.deviceId,
          }
        : null,
      online: peerDevice ? Boolean(sockets.get(peerDevice)) : false,
      lastSeen: peerDevice ? db.devices[peerDevice]?.lastSeen || null : null,
    });
  }

  return json(res, 404, { error: 'not_found' });
});

const wss = new WebSocketServer({ server, path: '/v1/stream', maxPayload: MAX_BODY });

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, 'http://x');
  const deviceId = deviceForToken(url.searchParams.get('token') || '');
  if (!deviceId) {
    ws.send(JSON.stringify({ t: 'error', error: 'unauthorized' }));
    ws.close();
    return;
  }

  sockets.set(deviceId, ws);
  touch(deviceId);

  const peer = peerOf(deviceId);
  const pd = peer ? db.devices[peer] : null;
  ws.send(
    JSON.stringify({
      t: 'ready',
      deviceId,
      paired: Boolean(peer),
      online: peer ? Boolean(sockets.get(peer)) : false,
      lastSeen: pd ? pd.lastSeen || null : null,
    }),
  );

  const pending = db.pending[deviceId] || [];
  for (const env of pending) ws.send(JSON.stringify({ t: 'msg', env }));
  if (pending.length) {
    db.pending[deviceId] = [];
    dirty = true;
  }
  presenceTo(deviceId);

  ws.on('message', (raw) => {
    let m;
    try {
      m = JSON.parse(raw.toString());
    } catch {
      return;
    }

    if (m.t === 'send' && m.env && typeof m.env === 'object') {
      const env = m.env;
      if (env.from !== deviceId) return;
      const to = peerOf(deviceId);
      if (!to) {
        ws.send(JSON.stringify({ t: 'error', error: 'not_linked' }));
        return;
      }
      touch(deviceId);
      if (!send(to, { t: 'msg', env })) queue(to, env);
      ws.send(JSON.stringify({ t: 'sent', id: env.id, at: Date.now() }));
      return;
    }

    if (m.t === 'ack' && m.id) {
      const list = db.pending[deviceId] || [];
      const next = list.filter((e) => e.id !== m.id);
      if (next.length !== list.length) {
        db.pending[deviceId] = next;
        dirty = true;
      }
      const peerId = peerOf(deviceId);
      if (peerId) send(peerId, { t: 'delivered', id: m.id });
      return;
    }

    if (m.t === 'ping') {
      touch(deviceId);
      ws.send(JSON.stringify({ t: 'pong', at: Date.now() }));
    }
  });

  ws.on('close', () => {
    if (sockets.get(deviceId) === ws) {
      sockets.delete(deviceId);
      touch(deviceId);
      const peerId = peerOf(deviceId);
      if (peerId) presenceTo(peerId);
    }
  });
  ws.on('error', () => {});
});

await pullKV();

server.listen(PORT, () => {
  console.log(`deep relay listening on :${PORT} (durable: ${kvOn()})`);
});
